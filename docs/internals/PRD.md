# Tidepool - product requirements document

**Status:** Draft v0.1
**Owner:** TBD
**Last updated:** 2026-12-14

---

## 1. Summary

Tidepool manages ephemeral development servers. Developers create a server when they need one, connect to it over SSH, mosh or a browser terminal, and Tidepool stops or terminates it automatically after a period of inactivity or when it reaches its maximum lifetime. Each user's home directory and each server's data volume persist across those terminations, so a fresh server picks up where the last one left off. A developer can pause auto-termination on a single server when they need it to stay up.

Tidepool also gives audited SSH access to long-lived servers it did not create. These **registered hosts** enroll with the agent (or without it), and access to them is granted by label, standing or just in time with approvals, and recorded through the same gateway (§7.35).

Tidepool runs as a single container on its own server (the control server). It keeps everything it manages in one SQLite database, serves a web UI that shows what is happening across the fleet as it happens, and records sessions for playback in the style of Gravitational Teleport. Servers are created through pluggable providers: scripts or OpenTofu/Terraform modules, with examples for DigitalOcean, AWS EC2, Incus/LXD, OrbStack and Docker.

## 2. Design philosophy

Where a trade-off exists between **end-user friendliness** and **strict correctness**, this document prefers end-user friendliness, with the correctness cost called out inline using a **⚖ Trade-off** callout. This is the same principle the Logpond PRD follows.

The callouts make these choices visible so future maintainers and operators can revisit them without re-discovering the rationale. Every trade-off callout in the body has a corresponding entry in §16; the index is the canonical list.

A second principle runs through the design: **admins set policy on templates, developers act within it.** Nearly every behavior in this document (idle action, recording, previews, pausing, storage mode, networking) is a template field with a global default. Developers never need to understand the policy to use a server; admins never need to edit code to change it.

## 3. Goals and non-goals

### 3.1 Goals

- Create development servers on demand from the web UI, the CLI, the API, or by connecting to a server that does not exist yet.
- Stop or terminate servers automatically after a period of inactivity, and when they reach a maximum lifetime, with notices before either happens.
- Let users pause auto-termination per server, within limits the template sets.
- Persist each user's home directory across servers, and each named server's data volume across terminate and recreate.
- Support SSH and mosh through a gateway on the control server, direct SSH and mosh to the server where a template allows it, and a browser terminal in the web UI.
- Record sessions for playback, live viewing and search, with a recording policy per template.
- Let owners share servers, let permitted users join live sessions, and expose HTTP and TCP ports through preview URLs.
- Pull secrets onto servers on demand from an external secret store, without Tidepool ever holding the secret values.
- Provide a web UI, mobile-friendly throughout, that shows activity, server state and timers as they change.
- Give audited SSH access to long-lived registered hosts: label-based standing access, just-in-time requests with approvals, optional break-glass, and the same recording and audit as ephemeral servers.
- Run as one Docker container on its own server, with all control state in one SQLite database.

### 3.2 Non-goals (v1)

- A multi-node or highly available control plane. An active/standby control server is a future enhancement (§18).
- Kubernetes as a provider or as a deployment target for Tidepool.
- Graphical desktop access (VNC, RDP).
- Port-forward UIs beyond the preview URLs of §7.18 and SSH's own forwarding.
- Billing. Cost estimates feed budgets (§7.21); Tidepool does not invoice anyone.
- Go-native cloud drivers. Every provider is a script or an OpenTofu/Terraform module in v1 (§7.3).
- First-class IDE integration. IDEs connect over SSH like any other client (§7.11.5).

## 4. Target user and use case

The intended users are a small engineering team (up to about 25 people) and the one operator or admin who runs Tidepool for them. Developers want a clean, capable machine for a branch, a review, an experiment or a long-running build, without keeping a fleet of personal VMs alive and paying for them overnight. They want their shell setup and dotfiles to be there every time, their work to survive the machine going away, and to connect with the tools they already use: `ssh`, `mosh`, VS Code Remote-SSH, or a browser when nothing else is at hand, including from a phone.

The admin wants spending to stay bounded without chasing people, wants to know who did what on which machine, and wants to change images, sizes and policies in one place. The same admin, or the team's operators, also want every SSH login to the team's long-lived servers to go through one audited path, with access granted for a reason and for a time rather than handed out forever.

## 5. Assumptions and constraints

- One control server per installation, run by one operator. Concurrent admin actions are not a design concern.
- Scale target for v1: up to about 25 users, about 50 servers and about 50 concurrent sessions on one control server.
- The operator has credentials for at least one provider, and the control server can reach that provider's API.
- Servers can reach the control server over the network (for the agent's outbound tunnel, §7.6), or the control server can reach them over a private network (VPC or WireGuard), as the template's reachability mode says (§7.10).
- If a VM goes away while Tidepool is down, Tidepool learns about it at the next reconciliation (§7.1.4). VMs keep running while the control server is down (§8.4).
- TLS for preview URLs is the operator's: a wildcard certificate, or TLS ending at a reverse proxy in front of Tidepool (§7.18).
- Secret values live in the operator's or users' secret stores, which must accept OIDC-federated identity for the default path (§7.19).

## 6. Terminology

- **Control server.** The host that runs the Tidepool container: the web UI and API, the SSH gateway, the mosh manager, the lifecycle manager and the SQLite database.
- **Gateway.** Tidepool's SSH server on the control server. It authenticates users, routes their connections to servers and records sessions.
- **Server (VM).** A development machine Tidepool manages: a cloud VM, an Incus instance or an OrbStack machine. "Server" in the UI and docs; "VM" in the API and data model.
- **Provider.** A configured way to create and destroy servers: a script or an OpenTofu/Terraform module plus its credentials (§7.3).
- **Template.** An admin-defined, versioned recipe for a server: provider, image, size, regions and every policy (§7.2).
- **Global defaults.** The configuration block every template inherits and overrides (§7.28).
- **Agent.** The `tidepool agent` process on each server. It joins the control server, keeps the tunnel open, reports activity, mounts storage, fetches secrets and records direct sessions (§7.6).
- **Join token.** A one-time credential in a new server's user-data that the agent exchanges for its identity (§7.4).
- **Home volume.** A user's persistent home directory. How it follows the user depends on the template's home storage mode (§7.9).
- **Seed mode.** How a new home gets its contents: `files` (template home files, user home files, an uploaded archive) or `volume` (a seed snapshot) (§7.9.2.1).
- **Home files.** Files with a path, mode and content (text with variables, or a secret ref) that seed new homes, edited in the UI by admins per template and by users for themselves (§7.9.2.1).
- **Group.** A set of users, local or linked to an auth proxy group, that permission sets, quotas and server shares can target (§7.26.5).
- **Data volume.** A persistent volume that belongs to a named server and mounts at `/workspace` by default (§7.9.4).
- **Session.** One interactive connection to a server: SSH, mosh or web terminal, through the gateway or direct.
- **Recording.** The captured terminal stream of a session (or job) in asciicast v2 format, plus its metadata (§7.15).
- **Idle.** No activity signal (§7.7) seen within the template's idle timeout.
- **Lifetime.** The time since a server reached `running`. The maximum lifetime is a template field.
- **Pause.** A hold on a server's idle and lifetime timers, with an expiry (§7.8).
- **Warm pool.** Pre-provisioned, unclaimed servers for a template, ready to be claimed by a user (§7.5).
- **Preview.** A URL on the control server that forwards to a port on a server (§7.18).
- **Job.** A non-interactive run: create a server, run a command, collect output and artifacts, terminate (§7.31).
- **Permission set.** An admin-defined set of permissions that can be granted to users or on a server (§7.26.4).
- **Registered host.** A long-lived server Tidepool did not create, enrolled for audited SSH access (§7.35). **Agentless host:** one enrolled without the agent.
- **Host profile.** The admin-defined, versioned policy for registered hosts (§7.35.2).
- **Login.** The Unix account a user reaches a registered host as: a **mapped login** (an existing account such as `deploy`) or a **created account** (the user's own) (§7.35.3).
- **Grant.** Permission to use a login on hosts: **standing** (from permission sets) or **just-in-time** (from an approved access request) (§7.35.5, §7.35.6).
- **Access request / approver.** A user's request for a time-limited grant, and the users allowed to approve it (§7.35.6).
- **Break-glass.** A self-granted, alerted and reviewed emergency grant (§7.35.7).
- **Secret store / secret ref.** An external secret backend and a mapping from one of its paths to an env var or file on the server (§7.19).

## 7. Functional requirements

### 7.1 Server lifecycle

#### 7.1.1 States

| State          | Meaning                                                                                   |
| -------------- | ----------------------------------------------------------------------------------------- |
| `pending`      | Accepted and queued; nothing created at the provider yet.                                 |
| `provisioning` | The provider's `create` is running.                                                       |
| `bootstrapping`| `create` returned and the instance exists; the agent is joining, mounting storage and running setup (§7.4). |
| `running`      | Ready for sessions. Idle and lifetime timers run.                                         |
| `stopping`     | Being powered off (idle or lifetime action `stop`, or a user/admin stop).                 |
| `stopped`      | Powered off; disk kept. Can be started again.                                             |
| `terminating`  | Volumes detaching and the instance being destroyed.                                       |
| `terminated`   | Destroyed and verified gone at the provider. The row is kept for history.                 |
| `failed`       | A step failed after its retries (§7.34). The error is shown in the UI and a notice sent.  |

```
             create
               │
               ▼
           pending ──► provisioning ──► bootstrapping ──► running
               │             │                │            │  ▲
               │             ▼                ▼            │  │ start
               └────────► failed ◄────────────┘            ▼  │
                             │                         stopping
                             │                            │
                             ▼                            ▼
                        terminating ◄─────────────── stopped
                             │        (lifetime, idle in stop state,
                             ▼         user/admin terminate)
                         terminated
```

A `running` server can go straight to `terminating` when its template's idle or lifetime action is `terminate`, or when a user or admin terminates it. A `failed` server goes to `terminating` through a cleanup job (§7.34.2).

A server becomes `running` when its agent reports that its bootstrap succeeded (§7.4.1), and `failed` when it reports that a step failed; a bootstrap that succeeds while the server is still `provisioning` is noted in the progress log, and the server goes straight to `running` once `create` returns. A server stuck in `bootstrapping` past its bootstrap deadline is made `failed` (§7.4.1). A `bootstrapping` server can be stopped as a `running` one can. Start takes a `stopped` server back to `bootstrapping`, and the agent's bootstrap, which runs again after each start, makes it `running` again; a stop that comes while the start's provider call runs is carried out again once it returns. Terminate takes a server in any state but `terminating` and `terminated` to `terminating`. A provider call that still fails after its retries (§7.34.1), or whose last attempt runs out of time, makes the server `failed`, with the error, when the server is still in the state the call was for. A job whose worker stops during its last attempt, as in a crash, can't do that, so at startup and whenever the job queue fails such a job, a server still `provisioning`, `stopping`, or `bootstrapping` after a start, whose last job for that failed and has none left to run, is made `failed` too. Every `failed` server's instance is then destroyed by a cleanup job (§7.34.2).

#### 7.1.2 Creating a server

A server is created through any of these channels. All of them take the same options and end in the same flow (§7.4).

- **Web UI.** A "New server" button opens a form with name, template, region, data volume size, repo URL and branch, and an optional pause. Submitting opens the server's detail page with the live progress log and a Connect menu (web terminal, SSH and mosh commands, ssh_config for IDEs). For now the form (`GET /vms/new`) takes the name, a template the user may use, one of its regions, the data volume size (§7.9.4) and an optional pause (§7.8), as the API does; the other options and the Connect menu come with their features.
- **CLI.** `tidepool create [name] [--template t] [--region r] [--data-size 50G] [--repo url] [--branch b] [--preset p] [--connect]`. It streams the progress log; `--connect` opens a shell when the server is ready. For now `create` takes `name`, `--template`, `--region`, `--pause`, `--queue` and `--data-size` and follows the server's stream (§13.11): each progress line goes to stderr with its local time as it arrives, and once the server is `running` the final line (or with `--json` the server, without progress lines) goes to stdout and it exits 0. A server that becomes `failed`, `stopping`, `stopped`, `terminating` or `terminated` first, or a wait longer than `--wait-timeout` (15 minutes by default), exits 1 with the error and a hint to see the log with `tidepool info <id> --events`. `--quiet` prints only the final line, and `--no-wait` returns at once. A stream that ends, drops, sends nothing for three heartbeats, or is refused with `429`, `502`, `503` or `504`, or a server that can't be reached, is opened again after the last event it sent, within `--wait-timeout`: after the server's `retry` (3 seconds), doubling up to 30 seconds while streams send no event. `401`, `403`, `404` and a response that isn't an event stream end the wait at once. After a `reset` the CLI reads the server and its log again, printing only lines it hasn't printed (by their ids). The other options come with their features. `tidepool list`, `info`, `start`, `stop` and `terminate` take a server's name or id; a terminated server, whose name may be in use again, is named by its id.
- **SSH.** Connecting to a name that does not exist (`ssh brave-otter@gateway`), or choosing "Create" in the interactive menu (§7.11.2). What happens is the connect behavior of §7.1.3.
- **API.** `POST /api/vms` (§13.2) returns the server and a job id.
- **Jobs.** `tidepool run` creates a job server (§7.31).

**Nothing is required.** With no options, the name is generated (an adjective and an animal, such as `brave-otter`), and the user's default template and region apply (§7.1.5). A user may only use templates their permission sets allow (§7.26.4). Until user defaults arrive, a user who may use one template gets it, one who may use several must name one, and the region is the template's first.

**Naming.** Names are unique per user and route SSH and previews, so they must be valid in a DNS label: lowercase letters, digits and hyphens, starting with a letter or digit and not ending with a hyphen, at most 32 characters. A name shaped like a server id (26 of `a-z` and `2-7`) is refused, so a name never reads as another server's id. A user can have as many servers as their quota allows (§7.21). Servers cannot be renamed or transferred to another owner in v1.

**No duplicate.** There is no "duplicate server" action. To start from an existing server's data, users clone its data volume (§7.29).

#### 7.1.3 Connecting to a missing or stopped server

When a user connects (SSH, mosh or web terminal) to a server that does not exist or is stopped, Tidepool does one of three things:

- **create** - create (or start) it, stream the progress log in the session, then open the shell;
- **prompt** - ask the user to confirm and, when creating, to pick a template and region;
- **refuse** - print the CLI or UI command that would create or start it.

Admins set this as a global default (`connect.on_missing`, `connect.on_stopped`) with a per-template override for stopped servers. For a missing server there is no template yet, so the global default (or the user's default template's override) applies; until user defaults (§7.1.5) arrive, the global `connect.on_missing` does.

Through the gateway (§7.11.2), asking needs a PTY. A session without one (a command, scp, sftp) still starts a stopped server when the mode is `create`, with the progress log on stderr so the command's output stays clean, and is refused with the command when the mode is `prompt`; a missing server is never created without a PTY, whatever the mode, so a script's typo makes no server, and the refusal names `tidepool create <name>` (with `--template <template>` when the user may use several). A create on connect takes the user's only usable template in its first region; with several the user picks one from a numbered list, and `prompt` also asks to confirm and, when the template has several, for the region; with none it is refused. A server already on its way (`pending`, `provisioning` or `bootstrapping`) is waited for in every mode, its progress log shown, and a `failed`, `stopping` or `terminating` one is refused with its state, the error of a failed one and the `tidepool info <id> --events` hint. A wait shows only the progress lines from the start or create on (the whole log for a server already on its way), lasts at most 15 minutes, and ends when the server fails, is stopped or terminated, the client leaves, or the user presses Ctrl-C on a PTY; ending a wait never cancels the server's create or start job. Starts and creates on connect are the user's, audited as `vm.start` and `vm.create` with the user as actor and the client's address, and checked against the user's quotas like any create or start (§7.21.1): a refusal is one line naming the quota (code `quota_exceeded`), and each quota warning is printed as a `tidepool: quota warning:` line before the progress log.

#### 7.1.4 Reconciliation

Every provider resource Tidepool creates carries labels (or tags, where the provider uses that term) with the installation id, the server id and the template id and version: `tidepool.installation`, `tidepool.vm`, `tidepool.template` and `tidepool.template_version`. The installation id is made when Tidepool first starts and kept in the database (`installation`, §10.1). At startup and periodically after, Tidepool lists each provider's resources by installation label and compares them with the database:

- a labeled resource with no row is an **orphan resource**;
- a row whose resource is gone is an **orphan row**;
- a running or stopped row whose resource the provider lists in the other of those states is a **state mismatch**.

Each is listed on the admin "Needs attention" page (§14.6), where an admin adopts or destroys an orphan resource and removes or re-links an orphan row (§7.34.3). A state mismatch has no action: it clears once the row and the resource agree, and reconciliation never changes the row. Tidepool never destroys an orphan on its own.

The check is a durable job (`reconcile.check`, one at a time): it is queued at startup, every `reconcile.interval` after (10 minutes unless set, at least 1 minute, `off` for none) and when an admin presses "Check now" (audited, `reconcile.check`). It lists each provider that isn't hidden with the `list` mode (§7.3.1) and compares one provider at a time, so a provider whose list fails keeps its items from the check before and shows the failure, and one without a `list` mode is shown as not checked. A row whose state changed after the list began, a row still being made or destroyed, and a row that has no instance yet are left for the next check, so a server in the middle of a lifecycle step is never listed. A row in `bootstrapping`, `running`, `stopping`, `stopped` or `failed` that records an instance the provider no longer lists is an orphan row, once confirmed: a provider lists only instances with the installation's label, so one whose label was stripped is left out, and Tidepool asks the provider for the status of the row's instance by its id. Only an instance status reports gone makes an orphan row; one in the state the row disagrees with (running for a stopped row, or stopped for a running one) is a state mismatch, and one in the row's state, or whose status fails, isn't listed. An instance a provider lists without the label counts as there too, so a stripped tag never makes its server an orphan row. An instance labelled for a live server that records another instance (an extra one, such as a create retried by hand) is an orphan resource too. Items and each provider's last check are kept in the database (`needs_attention` and `reconcile_checks`, §10.1); an item keeps the time it was first seen while it stays on the list. The page and the API show the oldest 500 items, with the total. The check does nothing at the provider beyond listing.

#### 7.1.5 User defaults and presets

Each user can set a default template and a default region (used when the template allows it), and can save **presets**: named sets of create options (template, region, data size, repo and branch). `tidepool create --preset api-work` and the "New server" form's preset picker apply one.

### 7.2 Templates

Admins define templates; developers pick one. A template holds:

| Group        | Fields                                                                                                 |
| ------------ | ------------------------------------------------------------------------------------------------------ |
| Identity     | name, description, version (§7.28), cost estimate from the provider (§7.21)                            |
| Infra        | provider, image, size, architecture (`amd64` or `arm64`), allowed regions (the first is the default), provider options |
| Bootstrap    | agent install mode (§7.4.3), setup script, home seed mode and home files or seed snapshot (§7.9.2.1), whether users may seed from their own snapshots, devcontainer support (§7.20.3) |
| Lifecycle    | idle timeout, max lifetime, idle action and lifetime action (`stop` or `terminate`), activity signals (§7.7), warning times |
| Pause        | pausing allowed, longest pause, the most time paused in all in a lifetime and in a calendar month (at least the longest pause when pausing is allowed), whether a pause holds the lifetime timer (§7.8); extending allowed and the most one lifetime's extensions add up to (§7.7.2) |
| Storage      | home storage mode and its settings (§7.9), second-server home behavior (§7.9.3), data volume default size and mount path, data volume expiry (§7.29), snapshot schedule and how many scheduled snapshots to keep (§7.29), data volume seed snapshot (§7.29), persistence excludes |
| Networking   | network mode (`private` or `public`), direct SSH/mosh allowed, reachability (`tunnel` or `private_network`) (§7.10) |
| Sessions     | recording policy (`off`, `output`, `output_input`) (§7.15), max session duration, idle-session disconnect (§7.11.6), recording retention (§7.16) |
| Previews     | preview access policy (owner's choice, or forced `private` or `public`), rate limit (§7.18)            |
| Agent        | offline grace and offline action (§7.6.6), provider retry limit (§7.34.1)                              |
| Pool         | warm pool mode (`off`, `fixed`, `schedule`), size or schedule, time zone, region, max age (§7.5)       |
| Secrets      | template secret refs (§7.19)                                                                           |
| Jobs         | max job runtime, whether jobs use the pool, whether jobs attach volumes (§7.31)                         |
| Connect      | override for connecting to a stopped server (§7.1.3)                                                   |

Any field left unset inherits from the global defaults block (§7.28). Templates are edited in the template editor (§14.5), which validates the template against its provider (for example, refusing block home storage on a provider that has no volumes; this comes with providers, §7.3) and offers a **test provision** button that creates, bootstraps and terminates a throwaway server and shows its progress log (this comes with servers).

A template's fields are the template-only fields (`description`, `provider`, `image`, `size`, `arch`, `regions`, `provider_options`, `agent_install` (`prebaked` or `cloud_init`), `setup_script` (at most 64 KiB), `home_network` (`mount_script`, `unmount_script`, `unreachable` and `credentials`, §7.9.6), `sudo` (default `true`, §7.9.2), `home_seed` (`mode` `files` or `volume`, `snapshot`, `user_snapshots`), `data_seed` (`snapshot`, §7.29), `home_files` (§7.9.2.1), `devcontainers`, `connect.on_stopped` and `recording_retention` (§7.16)) and every key of the defaults block (§7.25.1), with the same names and rules. Each value of `recording_retention` left unset is the global one of `retention.recordings` (§7.25.1). Without a value from the template or the defaults, `arch` is `amd64`, `agent_install` `cloud_init`, `home_seed.mode` `files`, `home_network.unreachable` `fail` and `connect.on_stopped` the global `connect.on_stopped`; `provider` must be set. A volume home seed needs `home.mode` `block` and a snapshot or user snapshots. Template secret refs (§7.19) come with that feature. `provider` must name a provider the configuration declares (§7.3), without regard to case: a template naming another has that problem, so it can't be created or published, and a declared template naming one is listed with the problem, can't be used, and is logged at startup and in a reload's warnings. Validation against what the provider supports (§7.3.1) comes with servers.

`provider_options` are choices a provider defines for its templates, such as the Docker example's runtime (§7.3.5): a mapping of at most 32 names, each 1-128 letters, digits and `_` not starting with a digit (the rule for environment variable names), to values of 1-256 characters without control characters or leading and trailing spaces. Tidepool checks only that shape and versions the options with the template; they reach the provider as `template.provider_options` in its request (§7.3.1), and the provider checks the names and values itself, refusing those it doesn't know with an error. The options are one field: a version that changes any of them changes `provider_options`, and one that leaves them unset inherits none. A provider's operator settings decide which values a template may choose, so a template editor, who isn't the operator, can't pick something the operator didn't allow.

A template's name is 1-64 letters, digits, `.`, `_` and `-`, starting with a letter or digit, and unique without regard to case (`409 name_taken`). Admins manage templates with `/api/admin/templates` (§13.8), `tidepool templates list`, `show`, `create`, `publish`, `edit` (rename) and `delete` (`create` and `publish` read the fields from a YAML or JSON file with `--spec-file`, and `publish --apply-policy` applies the policy changes), and the editor. A template can be renamed; permission sets refer to templates by id, so a rename doesn't change who can use it (§7.26.4). Deleting a template deletes its versions; deleting a template a server that isn't terminated was made from answers `409 template_in_use`. A spec that doesn't validate is refused with `400` and every problem, each starting with its key. A template whose settings stop validating because the defaults changed (for example, a warning no longer shorter than a changed idle timeout) is listed with its problems and can't be used until it is fixed. Developers see a summary of the templates their permission sets allow and that can be used with `GET /api/templates`, `tidepool templates list` and `tidepool templates show` (§7.28); a template they may not use, or one a declared template hides, answers `404` as one that doesn't exist does.

Templates can also be declared in the configuration file (`templates`, §7.25.1), where they are read-only and win over a database template of the same name, following the permission sets' rule (§7.25.1). Each is a mapping of `name` and the template's fields; `TIDEPOOL_TEMPLATES` takes the same list as JSON. A declared template's id is `config:` followed by its name in lower case, and it can't be renamed through the API or the editor. Its versions are stored like a database template's, published by `config` and recorded as `system`: the first time the file declares it, and whenever its fields change, at startup or on SIGHUP. A database template it hides can only be renamed or deleted. A template the file stops declaring keeps its stored versions but isn't listed.

### 7.3 Providers

A provider is a configured way to create and destroy servers. v1 has two provider types and no Go-native cloud drivers.

> **⚖ Trade-off.** Scripts and modules are slower to start and harder to type-check than native drivers, and error messages depend on the script author. We accept this so that any cloud, hypervisor or in-house tool works on day one, and so that the four shipped clouds are examples an operator can read and change rather than code compiled into the binary.

#### 7.3.1 Script providers

An executable invoked as a subprocess, in the shape of Logpond's archive script contract (Logpond §7.9.3). Each call is one mode:

| Mode       | Purpose                                                             |
| ---------- | ------------------------------------------------------------------- |
| `create`   | Create an instance from the request; return its id and addresses.  |
| `start`    | Power on a stopped instance.                                        |
| `stop`     | Power off an instance, keeping its disk.                            |
| `destroy`  | Destroy an instance.                                                |
| `status`   | Report an instance's state.                                         |
| `list`     | List instances with the installation label (for reconciliation).    |
| `discover` | List cloud instances with their address, tags and, where the cloud offers it, host key, for discovery sources (§7.35.13). |
| `volume-create`, `volume-attach`, `volume-detach`, `volume-delete`, `volume-resize` | Manage volumes. |
| `snapshot-create`, `snapshot-delete`, `volume-from-snapshot` | Manage snapshots. `snapshot-create` answers the `snapshot_id` and optionally the snapshot's `size_bytes` (§7.29). |
| `regions`, `sizes` | Report what the template editor may offer.                  |

The request is JSON on stdin: the mode, the server it is for (`vm`, with its id, name and owner, for `create`), the template's infra fields (`template`: `id`, `version`, `image`, `size`, `arch` and `provider_options`, §7.2), the region, labels, the user-data (§7.4.2, for `create` and `start`), volume specs, and the **state blob** from the previous call for this resource. The response is JSON on stdout: the result, an optional new state blob, and an optional `cost_estimate` (§7.21). Diagnostics go to stderr and are shown in the progress log. Exit 0 is success, exit 64 (`EX_USAGE`) means the script does not support the mode (shown in the template editor and used by template validation), and any other exit is a failure that is retried as §7.34.1 describes.

The state blob is opaque to Tidepool. It is stored in the database (§7.33) and handed back on every later call, so scripts keep no state of their own.

The script runs as `<path> <mode>`, with no shell between, as the user the server runs as, in a working directory of its own under `<data_dir>/provider-runs` that is removed after the call (and cleared at startup) and is also its `HOME` and `TMPDIR`. The directory (mode 0700) is named with 8 random characters, not the provider's name, so the paths in it stay short. Its environment is only `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` unless a declared provider sets one), `LANG=C.UTF-8`, `HOME`, `TMPDIR`, `TIDEPOOL_PROVIDER` and `TIDEPOOL_PROVIDER_MODE`, the provider's `env`, and, for a declared provider only, the variables its `pass_env` names from the control server's environment. Nothing else of the server's environment is inherited, so its secrets don't reach a script through the environment; a script still runs as the server's user and can read whatever that user can, which is why only the operator puts scripts in the folder. The request also carries `version` (1) and `provider`, and the values a template sets reach the script only inside it. The response is one JSON object with only `result`, `state` and `cost_estimate`, at most 1 MiB, with nothing but white space after it; empty output is an empty response. Each mode's result has a fixed shape, and one that doesn't fit is a failure: `create` answers `instance_id` and `addresses` (`public` and `private` lists), `start` optionally `user_data_delivered` (`true` when the provider put the request's user-data on the instance before or as it booted, §7.4.5), `status` a `state` of `pending`, `running`, `stopped` or `gone`, `list` its `instances`, each with `instance_id`, `state` and `labels`, `volume-create` and `volume-from-snapshot` a `volume_id`, `snapshot-create` a `snapshot_id`, `regions` its `regions` and `sizes` its `sizes`, and the other modes nothing. A response's `state` replaces the stored blob, `null` deletes it, and leaving it out keeps it. The last 64 KiB of stderr are kept. A call runs at most the provider's timeout (10 minutes unless set); when it runs out, when the caller's own deadline passes (which also counts as a timeout), or when the caller cancels the call (as a shutdown does), the script's process group gets `SIGTERM` and, 3 seconds later, `SIGKILL`, and whatever the script leaves running in its group when it exits is killed too. The 3 seconds fit inside the 4 seconds a cancelled job gets on a graceful shutdown (§7.34.2), so a shutdown keeps to its budget. A script that, told to stop, still exits 0 with a valid response has done its work: the call succeeds and its state is saved, even though the caller has gone. On Linux the script is also killed if the server dies. A script can still escape its group with `setsid`, and runs without resource limits; both are left for later. Every provider type passes one conformance suite (`internal/providers/providertest`).

Providers are declared in the configuration file or managed in the admin pages and API (§7.25.1). A provider managed in the database names its script by a plain file name in `<data_dir>/providers`, a folder whoever runs the server puts scripts in; browsers never upload or write a script. The server refuses a name with a `/`, `\` or `..`, a file that isn't a regular executable file in that folder or is a link resolving outside it, and, as sshd's `StrictModes` does, a script or any folder from it up to `/` that group or others can write (a sticky folder such as `/tmp` included) or that isn't owned by the server's user or root. A scripts folder owned by root, which the server can read but not write, is recommended. It checks both when the provider is saved and again at every call, so a script changed into a link after it was chosen is refused (the failure counts against the provider's health, §7.3.4). The check and the run are separate steps, since a `#!` script can't be run from an open file; the ownership rules are what keep the file from being swapped between them. The admin page's script field is a picker of the executable regular files directly in the folder (`GET /api/admin/providers/scripts`). A declared provider may still name any path, relative paths being under `<data_dir>/providers`, since the operator controls the file.

#### 7.3.2 OpenTofu/Terraform module providers

A module folder (or, for a declared provider, a module source address such as a registry address) the service runs with `opentofu.binary` (`tofu`, which the image ships; state encryption needs OpenTofu, so `terraform` works only with `opentofu.state_encryption` off). Each server gets its own state. The module contract:

- **Inputs:** `tidepool_vm` (id, name, owner, region, labels), `tidepool_template` (infra fields), `tidepool_provider_options` (the template's `provider_options`, a map of strings, empty when it sets none), `tidepool_user_data`, which the module must declare with `sensitive = true` since it holds the server's join token, `tidepool_volumes` (home and data volume specs), `tidepool_power` (`on` or `off`).
- **Outputs:** `instance_id` (a string), `addresses` (`public` and `private` lists), and optionally `cost_estimate` and `user_data_delivered` (a bool, the answer of a start whose module puts the new `tidepool_user_data` on the instance, §7.4.5).

Create is `apply` with `tidepool_power = "on"`; stop and start are `apply` with the power input changed, a start also with the start's `tidepool_user_data`, which replaces the create's in the inputs kept for later calls; `status` is `apply -refresh-only`, answering `running` or `stopped` by the power input while the module still has an `instance_id`, and `gone` once it doesn't or nothing was made; terminate is `destroy`, which deletes the server's state. `list` answers from what Tidepool keeps of each server's last inputs, without running OpenTofu; a server whose create never reported an `instance_id` (it failed, or was cut short) is listed as `pending` with an empty `instance_id`, so reconciliation (§7.1.4) can show what it may have left behind, and `start` and `stop` refuse it rather than create it afresh. State is kept in Tidepool's own database through the OpenTofu `http` backend (§7.33.1).

The volume, snapshot, `regions` and `sizes` modes run folders of the module, each a root module of its own with fixed names, and a module lists the ones it supports in `tidepool.json` at its root:

```
my-module/
  tidepool.json           {"modes": ["volume-create", "volume-delete", "volume-from-snapshot",
                                     "snapshot-create", "snapshot-delete", "regions", "sizes"]}
  main.tf ...             the server (the contract above)
  volume/main.tf ...      volume-create, -attach, -detach, -delete, -resize, volume-from-snapshot
  snapshot/main.tf ...    snapshot-create, snapshot-delete
  catalog/main.tf ...     regions, sizes
```

`tidepool.json` is one JSON object with only `modes`, a list of any of those ten modes, each at most once, and at most 64 KiB. It belongs to the module, so the module's checks and copy rules cover it. A module without it supports none of the ten, and a mode it doesn't list is answered as a script's exit 64 is, which doesn't count against the provider's health; a file that isn't valid, or that lists a mode whose folder the module doesn't have, fails the call as a provider error, which does. A `module.path` module's file is read before anything runs, so an unsupported mode is answered at once. A module fetched from `module.source` is fetched before its support is known, for every call of the ten, and read after the fetch; a call that fails before the file can be read (the fetch, or a call refused before it) is answered as unsupported too, which doesn't count against the provider's health. The call's resource has to be of the mode's kind (`vm:<id>` for a server's modes, `volume:<id>` and `snapshot:<id>` for the volume and snapshot folders'), checked before anything is recorded. As defence in depth, an id a call names besides its own resource (`snapshot-create`'s volume, `volume-from-snapshot`'s snapshot, `volume-attach`'s instance and a `create`'s volume ids) has to be one the provider's own records hold, from the folder of its kind, or the call fails before OpenTofu runs. `volume-attach` of a volume attached to another instance fails, and attaching it again to the same instance succeeds without running anything.

- **Volumes** (`volume/`). **Inputs:** `tidepool_volume` (`kind`, `size_bytes`, `mount_path`), `tidepool_region`, `tidepool_labels`, `tidepool_template` and `tidepool_provider_options` (as for a server), `tidepool_snapshot_id` (the snapshot `volume-from-snapshot` restores, else empty) and `tidepool_instance_id` (the instance the volume is attached to, else empty). **Outputs:** `volume_id` (a string) and optionally `cost_estimate`. `volume-create` and `volume-from-snapshot` are `apply`; `volume-attach` and `volume-detach` apply the volume's last inputs again with `tidepool_instance_id` set or emptied (a detach naming another instance than the one attached is refused), `volume-resize` with the new `size_bytes`, so a resize keeps the attachment and the snapshot the volume came from; `volume-delete` is `destroy`.
- **Snapshots** (`snapshot/`). **Inputs:** `tidepool_volume` (the source volume's `id`, `kind`, `size_bytes` and `mount_path`), `tidepool_region` and `tidepool_labels`. **Outputs:** `snapshot_id` (a string), optionally `size_bytes` (a whole number of bytes, the snapshot's own size where the cloud reports one, §7.29) and optionally `cost_estimate`. `snapshot-create` is `apply`, `snapshot-delete` is `destroy`.
- **Regions and sizes** (`catalog/`). **Input:** `tidepool_region` (the request's, for `sizes`). **Outputs:** `regions` and `sizes`, lists of names. It makes nothing, so it runs with no backend and keeps no state (OpenTofu's local state stays in the call's working directory, removed with it), with no state key needed even when state encryption is on; it still runs as every call does, in its own working and socket folders, with the provider's environment and the log's redactions, so a module can answer from its operator's `TF_VAR_*` settings.

Each volume and each snapshot has a state of its own, kept, locked and encrypted as a server's is, keyed by the resource Tidepool names in the call (`volume:<id>`, `snapshot:<id>`, as a server's is `vm:<id>`), and its last inputs are kept beside it; a volume or snapshot call that names no resource is refused. A resource keeps what it is: a server mode on a volume's resource, or a volume mode on a snapshot's, is refused, and `list` reports servers only. A retried create applies to what the last one made; attach, detach and resize refuse a volume whose create never reported a `volume_id`; deleting what is gone succeeds. A server's module never makes a volume that outlives it, so there is no `volume_ids` output: a `tidepool_volumes` spec with an `id` is a volume the volume folder made, which the server's module mounts or attaches, and one without an `id` is scratch space removed with the instance. Terminate destroys only the server's state, so its volumes and snapshots, in states of their own, are kept. Each folder has its own lock file, and the one Tidepool keeps for a folder that ships none (below) is kept for each folder apart.

Each call runs as a script does (§7.3.1): with no shell between, in a working directory of its own under `<data_dir>/provider-runs` that is also its `HOME` and `TMPDIR`, with the same environment (the fixed `PATH`, `LANG`, `TIDEPOOL_PROVIDER`, `TIDEPOOL_PROVIDER_MODE`, the provider's `env` and a declared provider's `pass_env`), and the same timeout. When the timeout runs out or the call is cancelled, OpenTofu gets `SIGTERM` and then `opentofu.cancel_grace` (2 minutes unless set) to finish writing the state of what it already made before `SIGKILL`, since a killed `apply` loses track of it. A graceful shutdown can't wait that long: once the server starts shutting down, a call still running gets `SIGKILL` 3 seconds after `SIGTERM`, as a script does, and what OpenTofu made but hadn't written yet is lost from its state; the server's inputs are kept, so the server lists as `pending` until it is destroyed. A Unix socket's path is at most 103 bytes on macOS and 107 on Linux, so provider plugins make their sockets not in the working directory, whose length depends on `storage.data_dir`, but in a folder of the call's own (mode 0700, removed with the working directory) in the server's temporary folder (`TMPDIR`, `/tmp` in the container). A plugin's socket (`plugin` and up to 10 digits) adds up to 17 bytes to that folder's path; if the temporary folder's path is too long for it, a call is refused before OpenTofu runs, with an error that names `TMPDIR`, rather than failing in OpenTofu with "Unrecognized remote plugin message". The module is copied into the working directory first (at most 1000 entries and 16 MiB, leaving out `.terraform`, `.git` and any `terraform.tfstate*`; a file its owner can run, such as a plugin in the module's `terraform.d/plugins`, stays runnable by the owner), and Tidepool adds `tidepool_backend.tf`, which configures the `http` backend, so a module must not configure a backend of its own. A source address is fetched instead with `tofu init -from-module`, the address reaching OpenTofu through `TF_CLI_ARGS_init` for that one command, never in its arguments, where other users of the host could read it. An address can carry credentials (a URL's user and password, or a query such as `?sshkey=` or a signed URL's token), so the API, the CLI, the admin page and the call's log show it with its user name and password and each query value as `***`; the credentials to fetch a module belong in the provider's `env` instead (`TF_TOKEN_<host>` for a registry, a Git credential helper's or SSH's settings for Git). A module should commit its dependency lock file, `.terraform.lock.hcl`: OpenTofu takes a provider from the shared plugin cache only when the lock file pins it. For a module folder without one, Tidepool keeps the lock file the first `tofu init` writes (kind `tofu-lock` in `provider_state`, keyed by the provider's id and, for the volume, snapshot and catalog folders, the folder, with a hash of the module) and copies it into later calls, until the module changes; a module fetched from a source address must ship its own, since OpenTofu fetches it into an empty folder and installs its providers as it does. `TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE`, which would use the cache without a lock file and so without its checksums, is refused for every provider. The calls are `tofu init`, then `apply`, `apply -refresh-only` or `destroy`, all with `-input=false -auto-approve`, and `tofu output -json` for the outputs, each with `-chdir` at the module's copy or at the folder the mode runs. The request's values reach the module only as variables in a JSON variables file (`-var-file`, mode 0600, removed with the working directory), never written into HCL. After the provider's variables, Tidepool sets its own, which no provider can set or pass: `PLUGIN_UNIX_SOCKET_DIR` (the call's socket folder, where provider plugins make their Unix sockets), `TF_DATA_DIR` (in the working directory), `TF_PLUGIN_CACHE_DIR` (`<data_dir>/provider-cache/tofu`, shared by every call), `TF_CLI_CONFIG_FILE=/dev/null`, `TF_IN_AUTOMATION`, `TF_INPUT=0`, `TF_ENCRYPTION` and the `TF_HTTP_*` variables that reach the run's state. `TF_CLI_ARGS` and `TF_CLI_ARGS_*`, which would add flags to every command, are refused for every provider. A database provider may set only `TF_VAR_*` and `TF_TOKEN_*` of OpenTofu's own variables (§7.25.1). The end of the calls' output, each command's under a `$ tofu ...` line, is a failure's log (64 KiB, like a script's stderr); in case a module shows a value it should have marked sensitive, every line of the user data at least 12 characters long (the join token's among them) is replaced in it by `***`. A create that fails partway keeps the server's inputs and state, so a later destroy can still remove what it made.

A database provider's module is the name of a folder in the scripts folder `<data_dir>/providers`, chosen in the admin page's picker (`GET /api/admin/providers/modules`). The server refuses a name with a `/`, `\` or `..`, a folder that is a link, and a module with a link, a special file or anything group or others can write or that isn't owned by the server's user or root, from the folder up to `/` and through the whole module, checked when it is saved and again at every call. A declared provider sets `module.path` (relative paths being under `<data_dir>/providers`) or `module.source`. A declared `module.path` may be a link, such as a mounted Kubernetes ConfigMap or Secret, whose folder and files are links too: its links are followed, while a database provider's module keeps refusing them. `.git` and `.terraform` folders are skipped by the module check, the picker's limits and the copy.

#### 7.3.3 Shipped examples

The repository ships each of these as both a script and a module, where the platform makes a module sensible:

| Platform        | Instances                  | Volumes                        | Notes |
| --------------- | -------------------------- | ------------------------------ | ----- |
| DigitalOcean    | Droplets                   | Block storage volumes          | |
| AWS EC2         | EC2 instances              | EBS volumes                    | IAM instance profiles also give the agent native access to AWS Secrets Manager (§7.19). |
| Incus/LXD       | VMs or system containers   | Custom storage volumes         | Block home mode uses custom storage volumes. |
| OrbStack        | Linux machines             | None (see §7.9.6)              | For running all of Tidepool on a Mac for development and testing, and as a remote Mac host driven over SSH. |
| Docker          | Containers                 | Named volumes or bind mounts   | Script, and a module with named volumes and snapshots but no bind mounts. See §7.3.5. |

#### 7.3.4 Provider health

A provider whose calls fail for reasons that are not the request's fault (API errors, timeouts, authentication failures) is marked **degraded** in the UI (§7.34.4). A script has no way to say a failure is the request's fault, so every failed call counts (a timeout, a script that can't be started, an exit other than 0 and 64, or a response that isn't valid) except a mode the script doesn't support and a call its caller cancelled. A provider is degraded after 3 such failures in a row, and healthy again at its next successful call. Health is kept in memory, so every provider starts healthy when the server starts; it is forgotten when a reload removes a declared provider or a database provider is deleted, and each change is logged, in the order the calls finished, and recorded in the activity feed as a system entry only admins see (`provider.degraded`, with the last failure, and `provider.healthy`). Admins see each provider's health, its last failure and the modes it has answered it doesn't support on the providers admin page (§14.11), with `GET /api/admin/providers` (§13.8), and with `tidepool providers list` and `tidepool providers show`.

While a provider is degraded, Tidepool makes no calls to it but one **probe** a minute: `list` when the provider supports it; else `status` of the oldest instance a live server of the provider records; else, when no server has an instance, the oldest create waiting for the provider is released to make its call as the probe. Only one such create is out at a time. A probe that succeeds makes the provider healthy, which releases the jobs waiting for it (§7.34.4); one that fails leaves it degraded, and the next probe comes a minute later. Every other call is refused before it is made, and the job that wanted it waits (§7.34.4).

#### 7.3.5 Docker

The Docker example is a script provider, `examples/providers/docker/provider.sh` in bash with `jq` and the `docker` CLI, that runs each server as a container. Its operator settings are the provider's `env` (a database provider can set those `providers_allowed_env` lists, §7.25.1, with the limits below), and a template chooses among what they allow with its `provider_options` (§7.2): `runtime`, `storage`, `agent` and `network`. Any other option, or a value the settings don't allow, fails the call with an error saying why. `DOCKER_PROVIDER_RUNTIMES` and `DOCKER_PROVIDER_NETWORKS` decide what templates may choose, so they belong to declared providers only: an admin who could set them could allow `privileged` or the `host` network, which is what these limits are there to refuse. The hosts (`DOCKER_HOST`, `DOCKER_PROVIDER_HOSTS`), `DOCKER_PROVIDER_BIND_ROOT`, `DOCKER_PROVIDER_AGENT_BINARY` and `DOCKER_PROVIDER_HELPER_IMAGE` decide which Docker the script drives, where its credentials go and which host paths and image containers get, so the example's documentation keeps them to declared providers too, unless the admins who manage providers may have root on the Docker hosts. The settings it suggests allowing are the sizes and the TLS and SSH material.

- **Hosts.** A Docker provider has one or more Docker hosts: the control server's own Docker (through its socket mounted into the Tidepool container), remote hosts over `ssh://` (Docker's SSH transport) or `tcp://` with client TLS certificates, and OrbStack's Docker engine on a Mac. **Each host is a region**: a template's allowed regions are host names, and named volumes live on their host. `DOCKER_HOST` is a single host, region `local` (the control server's socket when unset), and `DOCKER_PROVIDER_HOSTS` (`name=url,...`, the first the default) several. A host is `unix:///path`, `ssh://[user@]host[:port]` or `tcp://host:port`, and anything else is refused. An `ssh://` host needs its `known_hosts` lines in `DOCKER_PROVIDER_SSH_KNOWN_HOSTS` and checks them strictly, with a key in `DOCKER_PROVIDER_SSH_KEY` or, for a declared provider, an agent through `pass_env`; the script writes them and an `ssh` config into the call's own `TMPDIR`, since `ssh` reads the user's home folder rather than `HOME`. A `tcp://` host needs client TLS, as PEM values in `DOCKER_PROVIDER_TLS_CA`, `_CERT` and `_KEY` (a database provider can't set `DOCKER_CERT_PATH`, a `*PATH` name) or, for a declared provider, `DOCKER_CERT_PATH`.
- **Sizes.** A template's sizes are named CPU and memory limit sets, `DOCKER_PROVIDER_SIZES` as `name=cpus:memory,...` (by default `1cpu-1g`, `2cpu-4g` and `4cpu-8g`), applied as container limits. A template without a size gets the first.
- **Agent as PID 1.** Containers have no init system or cloud-init, so the container's entrypoint is `tidepool agent --user-data /etc/tidepool/user-data` (under `tini`, or Docker's `--init` for a mounted agent). The agent runs sshd itself (§7.6.1) and does the bootstrap steps of §7.4.1 from the user-data the script copies in as `/etc/tidepool/user-data` (mode 0600) before starting the container, in place of cloud-init.
- **Agent install.** The template chooses with `agent`: `prebaked` (the default), an image built `FROM` the shipped Tidepool base server image (agent and sshd included) that runs it, or `mounted`, any image with the agent binary the operator names in `DOCKER_PROVIDER_AGENT_BINARY` bind-mounted in read-only at `/usr/local/bin/tidepool` and sshd installed by the agent if missing (§7.6.1).
- **Base server image.** `ghcr.io/josegonzalez/tidepool-base` (`images/base/Dockerfile`) is Debian `trixie-slim`, pinned by the same digest as the control server's image, with the agent at `/usr/local/bin/tidepool` and the Debian packages `openssh-server`, `sudo`, `tini` and `ca-certificates`. Its entrypoint is `tini` running `tidepool agent --user-data /etc/tidepool/user-data` as root, and it runs no other service than the agent and the sshd the agent starts. The build removes the host keys the package makes, so every container makes its own the first time the agent starts sshd, and a drop-in turns password, keyboard-interactive and root logins off; the sshd step's drop-in (§7.11.3) adds the CA trust. It is built and published with every release beside the control server's image, for `linux/amd64` and `linux/arm64`, with the same tags (§15.2), and signed the same way, and the documentation tells operators to build `FROM` it pinned by digest.
- **Storage.** The template chooses with `storage`: named volumes (`volume`, the default) or bind mounts (`bind`, folders under the operator's `DOCKER_PROVIDER_BIND_ROOT` on the host) for homes and data volumes. Either counts as `block` home mode, tied to its host the way a block volume is tied to a region. Docker can't add or remove a mount on an existing container, so `volume-attach`, `volume-detach` and `volume-resize` (Docker volumes have no size) exit 64: a server's volumes are mounted when it is created, from the volumes with an id in the create request, and a volume spec without an id gets an anonymous volume removed with the container, so nothing Tidepool doesn't track outlives it. `volume-create` and `volume-from-snapshot` read `storage` from the request's template. The shipped script implements the snapshot modes by archiving a volume with `tar` into a snapshot volume on its host, in a throwaway container of a small helper image (`DOCKER_PROVIDER_HELPER_IMAGE`, `busybox` pinned by digest by default) with no network, every capability dropped but `CHOWN`, `DAC_OVERRIDE`, `FOWNER` and `FSETID`, `no-new-privileges`, and capped processes and memory. A named volume or snapshot an id names counts only with the `tidepool.docker.kind` label the script gives it (`volume` for a server's mount and a snapshot's source, `snapshot` for a restore), so an id can't name another volume on the host; that it belongs to the caller is the Service's to check. Bind folders are made mode 0700, and the operator keeps the bind root mode 0700 on a filesystem mounted `nosuid,nodev`. A bind folder is deleted only when no container mounts it: it is emptied with only it mounted, then removed.
- **Ids.** Instance, volume and snapshot ids are `<host>:<name>`, so a call that names only an id finds its host, and the script keeps no state blob.
- **Stop and start.** Stop is `docker stop`, which keeps the container and its filesystem; start copies the start's user-data, with its fresh join token, into the container as `/etc/tidepool/user-data` (root, mode 0600, copied as a tar archive whose entries root owns, since `docker cp` otherwise keeps the server user's ownership, which the agent refuses) while it is still stopped, answers `user_data_delivered`, and then resumes it, and unpauses a paused container, which status reports as stopped (its running agent reads the new token the next time it joins). Terminate removes the container and its anonymous volumes and keeps the named volumes and bind folders.
- **Isolation.** The template chooses the runtime with `runtime`: `runc` unprivileged, gVisor (`runsc`), Sysbox (`sysbox-runc`), or `privileged`, among those the operator lists in `DOCKER_PROVIDER_RUNTIMES` (`runc` and `runsc` by default; the first is the default runtime), so `privileged` and Sysbox work only when the operator allows them. Devcontainers (§7.20.3) need Sysbox or privileged. The template editor shows a warning when a template's provider options set `runtime=privileged`: a privileged container is root on its host.
- **Reachability.** The template chooses the agent's tunnel (§7.6.2), the default, or, with `network`, a Docker network such as one shared with the Tidepool container on the control server's own host, among those the operator lists in `DOCKER_PROVIDER_NETWORKS` (none by default). No ports are published in either case.
- **Values.** Every value from the request is read with `jq`, checked (image, size, region, label and mount path shapes, ids the script made, and no control characters in labels and options), and passed to `docker` as an argument of its own, never through `eval` or a shell string (§7.28). The script is shellcheck clean, has bats tests with a fake `docker`, and passes the conformance suite against a real Docker in CI.

> **⚖ Trade-off.** Giving Tidepool the control server's Docker socket gives it root on that host, and so gives root on the control server to anything that compromises Tidepool. We allow it, with a warning in the docs and the provider settings, because running servers next to Tidepool is the simplest setup for a small team and for local development. Remote Docker hosts avoid it.

The repository also ships the Docker example as a module, `examples/providers/opentofu-docker`, which shows the module contract (§7.3.2) with the `kreuzwerker/docker` provider, pinned with a committed `.terraform.lock.hcl` for Linux and macOS on amd64 and arm64. It has one Docker host, taken only from OpenTofu's environment (`DOCKER_HOST`, and `DOCKER_CERT_PATH` with `DOCKER_TLS_VERIFY` for a `tcp://` host), and doesn't use the region. Its operator settings are module variables set as `TF_VAR_*` in the provider's `env`: `sizes` (each with optional `hourly_cents`, reported as the cost estimate), `runtimes` (`runc` and `runsc` by default), `networks` (none by default), `stop_timeout` and `helper_image` (as the script's). Its documentation keeps the host, `runtimes`, `networks` and `helper_image` to declared providers and suggests allowing `TF_VAR_sizes` and `TF_VAR_stop_timeout`. A template chooses `runtime` and `network` with its `provider_options`, as with the script, and anything else, or a value the settings don't allow, fails the apply's preconditions before anything is made. The module never sets devices, capabilities or bind mounts, and sets privileged mode only for an allowed `privileged` runtime. The container is made stopped, and OpenTofu's Docker provider never starts it: before its first start, and before each start while it is stopped, the module copies the user-data in as `/etc/tidepool/user-data` (root, mode 0600) with `docker container cp -`, run by the `hashicorp/local` provider's ephemeral `local_command` with a tar archive of the file on its standard input and no shell, and answers `user_data_delivered`. The module writes no file and keeps nothing in OpenTofu's state, since an ephemeral resource's input isn't stored and the variable is sensitive; only the runner's inputs file (`tidepool.tfvars.json`, mode 0600) in the call's working directory holds the token, until the call ends and the directory is removed. This needs OpenTofu 1.11 or later. An apply that only checks the container (status) copies the same user-data again, which an agent reading it meanwhile retries. Stop and start keep the container: the module starts it with `docker container start` and stops it with `docker container stop` in a `local-exec` provisioner, run with the CLI and no shell, at every apply, so a container started or stopped outside Tidepool is put back as the power input says. The container's addresses are read with `docker container inspect` once it has started, since the Docker provider reads them before its first start. A server keeps the image it was made from, so a tag that moves on the host doesn't replace its container. Its `tidepool.json` lists `volume-create`, `volume-delete`, `volume-from-snapshot`, `snapshot-create`, `snapshot-delete`, `regions` and `sizes`. A volume is a named volume `tpv-<16 hex>` and a snapshot a volume `tps-<16 hex>` holding a `tar` archive, made and restored in a throwaway helper container as the script's are; `volume-attach`, `volume-detach` and `volume-resize` aren't listed, for the script's reasons. `regions` answers one region, `local`, and `sizes` the sizes' names. A volume spec with an id mounts that named volume, and one without gets an anonymous volume removed with the container. The module checks only an id's shape and kind: a volume or snapshot id has to be a `tpv-` or `tps-` name whose `tidepool.docker.kind` label is `volume` or `snapshot`, so an id can't name a host path or another volume on the host, and a volume or snapshot that doesn't exist fails the call before Docker would make an empty one in its place. That a volume or snapshot belongs to the calling user is the Service's to check. The module has no bind mounts and no `agent` and `storage` options. Its conformance suite, including the volume and snapshot modes, a snapshot's round trip into a second server, stop and start, the encrypted state and the operator's limits run through the OpenTofu runner against a real Docker in CI.

### 7.4 Spawn flow and bootstrap

#### 7.4.1 The flow

1. **Trigger.** A create comes from one of the channels in §7.1.2. Quotas are checked (§7.21.1) in the create's transaction; a `block` or `stop` quota the create would go past refuses here, and a `warn` one lets it through with the warning.
2. **Warm pool.** If the template has a warm pool with a ready server in the pool's region and the create matches the pool (§7.5), that server is claimed in the create's transaction and the flow continues at step 6.
3. **Provision.** A job calls the provider's `create` with labels and user-data. The server is `provisioning` while `create` runs, and `bootstrapping` once it returns. A retry adopts an instance an earlier attempt made, with the join token it was given, rather than making a second one: the one the server records, else the one the provider's `list` finds with the server's labels (§7.1.4). When `list` finds several, the attempt fails and terminate destroys them all; a provider without `list` makes another.
4. **Bootstrap.** The instance boots. User-data carries a one-time join token, the control server's URL and CA certificate, and (for the cloud-init install mode) the agent install step.
5. **Agent joins.** The agent exchanges the join token for its identity (§7.4.4) and, in `tunnel` reachability mode, opens its tunnel (§7.6.2).
6. **Attach and set up.** The provider mounts the home and data volumes at the paths the create request names (§7.9.3). The agent then checks they are mounted and gives them to the user, makes sshd trust the SSH CA (§7.11.3), runs the template's setup script (§7.20.2), creates the user account with the user's UID/GID (§7.9.2), fetches secrets (§7.19), runs the user's dotfiles or setup hook when the home is new (§7.20), clones the repo if one was given, and builds the devcontainer if the template supports it and the repo has one (§7.20.3).
7. **Running.** The idle and lifetime timers start.

Each step reports to the **progress log**, which streams to the server's detail page, the CLI, and any SSH session waiting on the server. Each line is published on the server's stream (`GET /api/vms/{id}/stream`, §13.11) once the transaction that stores it commits, in the order the transactions commit, so a line that is rolled back is never shown; the stream also carries the server each time its state changes. If any step runs out of time or fails after retries (§7.34.1), the server becomes `failed` and a cleanup job destroys the instance (§7.34.2).

**Bootstrap deadline.** The control server fails a `bootstrapping` server that doesn't finish in time, checking every 30 seconds. Until the server's agent is seen, the deadline is 16 minutes, the join token's 15 minutes and one more, and the error says the agent didn't connect in time. Once the agent is seen, the deadline is 16 minutes, one more for the agent to read its plan, and the run's worst case: each of its steps tried the template's `retries.attempts` times at its step timeout (the `sshd` step's 12 minutes, the setup script's 30, a sync home's `sync_restore` 30, `home_seed`'s 10 when the template's `home_seed.mode` is `files`, the others' 2), with the waits between attempts; the error then says the bootstrap didn't finish in time. A server with a job still to run, such as a start waiting for its provider (§7.34.4), has no deadline yet, and the deadline counts from the later of when the server became `bootstrapping` and when its last job finished.

**Bootstrap steps.** Each time its tunnel opens, the agent reads its plan, `GET /agent/bootstrap` (§13.12). While the server is `provisioning` or `bootstrapping` the plan names a run and its steps, in order: `mounts` (only when the server has volumes, §7.9.3), `sshd` (trust the SSH CA, §7.11.3), `setup_script` (only when the template has one, §7.20.2), `network_mount` (only for a `network` home, §7.9.6), `account` (the owner's account and sudo, §7.9.2), `sync_restore` (only for a sync home, §7.9.5) and `home_seed` (only when the owner's home may be new and there are home files or archives to write, §7.9.2.1). After a start the run's steps are `mounts`, `sshd`, `network_mount`, `account` and `sync_restore` again, since the setup script ran once already, and `home_seed` while the home is still new. A `network_mount` step's success says which home it got, the network home or a temporary local one, and the server's home follows. A run whose `network_mount` got a temporary local home seeds that home when it is new but doesn't mark the server's home seeded, so the run that later mounts the network home still seeds it when the mount script says it is new. An unclaimed warm pool server's run has no `account` step; a claim starts a new run of `mounts` (when the user has volumes), `sshd`, `network_mount` (for a `network` home, whose credentials only the owner's server gets, §7.9.6.1) and `account`, and the control server asks the agent through its tunnel to read its plan, which starts a plan's new run (§7.5). Until the claim's job has attached the user's volumes, the plan names no run, so the run the agent gets after it mounts them. The agent reports each step `started`, `retrying`, `succeeded` or `failed` over the control stream (§7.6.2), with a detail of at most 4 KiB, such as the start of a failed step's error and the end of a command's output, and then the run's end. Each step is tried the template's `retries.attempts` times (at most 20, also for versions stored before that limit), waiting `retries.initial_backoff` and twice as long after each attempt, at most 10 minutes; an attempt of the setup script or of `sync_restore` may take 30 minutes, of the `sshd` step 12 when it installs sshd (§7.6.1), of `home_seed` 10, and of any other step 2. A run keeps the steps it was made with. The control server takes the reports of the current run's steps only, refusing other steps as a protocol violation, at most 100 lines a run, and on the run's end makes the server `running`, or `failed` with the step and the start of its error; a success while the server is still `provisioning` is noted once. An agent that reconnects sends its last run's end again. A command's output goes to a file in the agent's state folder rather than a pipe, so a setup script that starts a daemon returns when it exits and the daemon keeps running. The agent holds a self-upgrade, or the rollback of one, while a run is under way, and starts no run while one is tried, since a new process would kill the run's commands and run its steps again; heartbeats start when the tunnel opens, whether or not the plan can be read. A create attempt that makes a new instance forgets the server's bootstrap first, so the new instance bootstraps from the start, and once the instance is recorded revokes the certificates of any earlier attempt's agent: those not issued from the new instance's join token or renewed from one. A run records the join token the certificate of the agent that made it comes from; when the new instance is recorded, a run or success that isn't from its token, as an earlier instance's agent that reconnected while the create ran, is forgotten too, so the server waits for the new instance's own bootstrap. An attempt that adopts an earlier instance keeps its agent. Secrets, dotfiles, the repo and devcontainers come with their features.

#### 7.4.2 User-data

Tidepool generates cloud-init user-data for every server. Providers pass it to the instance unchanged (cloud-init for clouds and Incus; the OrbStack example runs the same steps through `orb` after the machine starts).

The user-data is a `#cloud-config` that writes, as root, the TLS CA bundle to `/etc/tidepool/ca.pem` (its root, and during a rotation the next or retiring one too, §8.7.4), the server's join token to `/etc/tidepool/join-token` (mode `0600`), the agent's settings (`TIDEPOOL_AGENT_URL`, `TIDEPOOL_CA_FILE` and `TIDEPOOL_JOIN_TOKEN_FILE`) to `/etc/tidepool/agent.env`, and a systemd unit that runs `tidepool agent` with them, and then enables and starts the unit. With the cloud-init install mode it also writes an install script, `/etc/tidepool/install-agent.sh` (mode `0700`), and runs it instead: it downloads the agent from `GET /agent/download?arch=...` on `public_url` (§13.12) with `curl`, over `https` only, redirects included, trying a transient failure again (a refused connection, a timeout, or a `429` after its `Retry-After`, as when many servers behind one address start at once) up to 10 times within 15 minutes, with 30 seconds to connect and 10 minutes per try, checks the binary's SHA-256 against `Tidepool-Agent-Sha256` and the TLS CA's signature of it (§7.6.4) against each certificate in `/etc/tidepool/ca.pem` with `openssl`, and only then installs the agent and starts the unit. A binary that fails either check is never run. The cloud-init install mode therefore needs an `https` `public_url`, which creating a server from such a template checks, and an image with `curl` and `openssl`. Each server gets its own join token, made when its create job runs; a retry's token replaces the last attempt's, unless the retry adopts the earlier attempt's instance. Each start gets a fresh one too, in user-data the start request carries (§7.4.5).

On an instance without cloud-init, as with the Docker example, which copies the user-data in as `/etc/tidepool/user-data` (§7.3.5), `tidepool agent --user-data FILE` takes the agent URL, the CA and the join token from it, reading the file again for the token each time it joins, and for the CA before each connection, as it reads `TIDEPOOL_JOIN_TOKEN_FILE`, so a start's fresh token reaches an agent that was already running. It refuses anything else in the file: other keys, files or commands, a token file another user could read, an agent URL that isn't `https`, or a CA that isn't certificates. It also refuses a user-data file that anyone can read, since it holds the token, one that its group or anyone can write, and one owned by neither root nor the agent's user, since it names the control server the agent trusts. User-data carries no setup steps: the agent reads them from the control server once its tunnel opens (§7.4.1).

#### 7.4.3 Agent install mode

Set per template:

- **Prebaked image.** The image already has the agent installed. Fastest start.
- **Cloud-init install.** A stock image with `curl` and `openssl`; user-data downloads the agent from the control server (`GET /agent/download?arch=...`, §13.12), checks its hash and signature (§7.4.2) and starts it.

#### 7.4.4 Join token and agent identity

The join token is valid once, for 15 minutes, and is stored only as its SHA-256. The agent makes its own key (ECDSA P-256 or P-384, or Ed25519) and exchanges the token and a certificate request for it for an mTLS client certificate issued by Tidepool's internal TLS CA, valid for 24 hours and renewed by the agent at half its lifetime. The certificate names the server id, as its common name `vm:<id>` and its URI SAN `tidepool://vm/<id>`, so its private key never leaves the server. Renewing takes the current certificate and a new certificate request, is open only to the agent's newest certificate and at most once a minute, and revokes the certificate it replaces at once. An agent may renew 3 times at once and once more each hour, counted by the agent its certificate names rather than by the certificate, so a new certificate doesn't start the count over; the agent renews every 12 hours, and a couple of retries after renewals the server failed fit in the burst. A renewal past that is refused with `429 renew_rate_limited` and a `Retry-After` of the seconds until the next, rounded up, before its body is read and before anything is written, its audit entry included; the control server logs it, and the agent keeps its certificate and waits the `Retry-After` (§7.6.2). This limit is also what bounds the renewal audits (`agent_cert.renew` and `agent_cert.address_change`, at most two entries a renewal): they have no budget of their own, since holding or dropping them would hide the record of certificates that were actually issued. The limit is kept for at most 10,000 agents, an agent dropped once its budget has refilled and, when full, the one closest to refilled, as the tunnel's limits are. Certificates and join tokens are deleted 30 days after they expire, except certificates a renewal replaced, which nothing checks once they expire and whose renewal the audit log keeps: they are deleted 1 day after they expire, so an agent's renewals keep a few rows. A deleted certificate's join token passes to the certificate that replaced it, so the certificates a create retry keeps (§7.4.1) and the join token a bootstrap run records are still found. Joining again, as after a certificate expired while the server was stopped (§7.4.5), revokes the server's earlier certificates. Terminating a server revokes its certificate. Tidepool is the only party that checks these certificates, so there is no CRL: every request on the agent listener checks the presented certificate against the certificates Tidepool issued (`agent_certs`, §10.1), and a revoked one stops working at once. Creating, using and revoking join tokens, and issuing, renewing and revoking certificates, are audited, refusals included. Each certificate keeps the client address it was issued to, and a renewal from another address than the one that got the certificate it replaces is audited as `agent_cert.address_change`, naming both, since whoever renews first with a copied certificate locks the real agent out. A join from an address that isn't one of those the provider reported for the server, once it has reported some, is audited as `agent.join_address_mismatch`, naming the address and the server's. It isn't refused, since behind NAT or on a private network an agent joins from an address its provider doesn't report. A join token that expires before use leaves the server in `bootstrapping` until the step times out, and the server becomes `failed`.

The agent endpoints (§13.12) are served on an address of their own, `server.agent_listen` (port 8443 by default), where Tidepool ends TLS itself with a certificate from its TLS CA, made at startup for the host of `server.agent_url` (by default `public_url`'s host on that port) and made again at half its 30-day lifetime. Agents reach it at `server.agent_url` and trust the TLS CA's certificate, which user-data carries (§7.4.1). The operator must not end TLS for that port at a proxy, since the agents' client certificates have to reach Tidepool (§15.5). Changing `public_url` or `server.agent_url` needs a restart, like the listen addresses (§7.25.2), since the listener's certificate is made for the host at startup. The listener takes TLS 1.3 and HTTP/1.1 only, gives the TLS handshake and request headers 5 seconds and a request 30 seconds to send its headers and body, and holds at most 4096 connections at once. A connection counts as an agent's only once the agent gate has accepted its certificate, checked against `agent_certs`, on an agent route; until then, and for joins, revoked certificates and connections without one, it is unverified. Unverified connections have a budget of their own: at most 256 at once, the oldest closed when a new one arrives with the budget full, and 8 from one address (an IPv6 address by its /64), more from that address closed at once. An agent holds at most 4 connections (its tunnel and a few while it renews) and one address at most 1024 agents' connections, for agents behind one NAT; another request is answered `429 too_many_connections`. A request without a verified client certificate, and every refused request, closes its connection after the response. After 5 refused join tokens from one address, joins from it wait a minute, doubling up to 15 minutes, as invite acceptance does (§7.26.1); a token's format and its hash are checked before any write. Unlike sign-in and invite acceptance, this limiter doesn't fail closed: when it holds 10,000 blocked addresses, a new one takes the place of the one closest to unblocking, since join tokens are 256-bit random values no number of guesses finds, and failing closed would turn away every agent.

An agent whose certificate expired, as while its server was stopped, must join without presenting it: the listener verifies a presented client certificate during the TLS handshake, so an expired one fails the handshake before the request is read. The agent drops its expired certificate and joins with a new token.

#### 7.4.5 Stop, start and terminate

- **Stop** powers the instance off through the provider and keeps its disk and volumes attached. A network home is unmounted first, when the agent is connected (§7.9.6).
- **Start** powers it on. Each attempt of the start job revokes the server's unused join tokens, makes a fresh one, and passes user-data with it in the provider's `start` request (`user_data`, and `tidepool_user_data` for a module), which a provider puts on the instance before or as it boots and answers `user_data_delivered`; the shipped Docker script and module copy it into the stopped container. The agent prefers its certificate while it is valid, so a start within the certificate's 24 hours keeps its identity (and the renewal and tunnel limits, counted by agent, carry on); an agent whose certificate expired while stopped, or that never joined, joins with the fresh token, which revokes its earlier certificates. A start token the agent didn't need is revoked once the server is running again. A bootstrap run records the token the agent's certificate comes from (§7.4.1), so either way the start's bootstrap is accepted, and an earlier instance's agent, whose certificates a create retry revoked, can't connect. A provider that can't deliver user-data on start still works for stops shorter than the certificate's life; when it doesn't answer `user_data_delivered` and the agent holds no certificate that is valid for at least the join token's 15 minutes more (it expired while the server was stopped, expires as the agent boots, or the agent never joined), nothing lets the agent connect, so the start makes the server `failed` with "the agent has no valid certificate and its provider can't deliver a new join token on start; terminate the server and create it again". A start whose own steps (making the token, or checking the certificate) fail on its last attempt makes the server `failed` too, saying which step failed. The token is kept out of the start's stored job error and the provider's recorded health error as it is out of the server's error and progress log. The agent then remounts and re-runs the setup steps that must run on every boot (secret fetch, mounts). The home and data volumes are as they were.
- **Terminate** stops sessions, has the agent flush recordings and unmount (when it is reachable), detaches the volumes, destroys the instance, and calls `status` (or `list`) until the provider confirms it is gone. It cancels the server's pending jobs and leaves a job already running for the server, such as a create still in the provider, to finish first, so the instance that job makes is recorded and destroyed too. Every live instance `list` finds with the server's labels is destroyed as well as the recorded one, as one a failed create made all the same. Terminate revokes the server's join tokens and agent certificates when it is asked for and again when its job runs; a join token of a `terminating` or `terminated` server is refused. A server holding its sync home's write lease keeps its agent's certificate until its job has pushed the home, and a push that keeps failing for 15 minutes puts the server back (§7.9.5). A server with a network home (§7.9.6) keeps its agent's certificate until the terminate job's first attempt has asked it to unmount the home, and at most 2 minutes from the terminate, when a timer revokes it whatever happened, so a terminate is never held longer. Meanwhile the agent gets no plan and can't renew its certificate (a renewal for a `terminating` or `terminated` server is refused). The terminate job retries until it succeeds.

### 7.5 Warm pools

A template can keep a warm pool: servers that are booted, have a joined agent and have run the template's setup script, but have no user, no volumes and no secrets. Pool servers have no owner: they don't show in anyone's server list, don't count against anyone's quotas, and run no idle or lifetime timer (the max age replaces those). Their bootstrap runs every step but `account` (§7.4.1).

- **Config.** A template's `pool` field sets `mode` (`off`, `fixed` or `schedule`), `size` (the servers a `fixed` pool keeps ready, 1-100), `schedule` (a `schedule` pool's windows), `time_zone`, `region` (one of the template's regions; the template's first region when empty) and `max_age` (default 24 hours).
- **Sizing.** A `fixed` pool keeps `size` servers ready. A `schedule` pool keeps the sizes its windows give by weekday and time of day. Each window is written `<days> <from>-<to> <size>`, for example `weekdays 08:00-18:00 3`: days are a day (`mon`), a range (`mon-fri`, or `fri-mon` across the weekend), `daily`, `weekdays` or `weekends`; times are on the 24-hour clock, `to` may be `24:00`, and a window whose `to` is before its `from` runs past midnight into the next day. Outside every window the pool keeps none, and where windows overlap the largest size wins. At most 50 windows. A schedule is read on the wall clock of `pool.time_zone`, else the installation's (`server.time_zone`, default UTC), so it follows daylight saving time.
- **Claim.** A create of the template's current version, in the pool's region, claims the oldest ready pool server whose agent isn't missing and was seen in the last 90 seconds instead of provisioning one, in the create's transaction. A create that doesn't match (another region, or a template version whose settings differ in more than the pool's own) provisions a server as usual. The claim checks the user's quotas as for a new server. A user who terminated a server of their own claimed from any pool in the last 10 minutes provisions fresh instead of claiming, without a refusal, and that server's boot counts against them, so claiming and terminating in a loop can't drain the pool budget with replacements. The claimed server keeps its id and gets the user as owner, the create's name, and a new place in the list; its lifetime and cost count from the claim, and pauses and sent warnings left on the pool server are dropped. It goes back to `bootstrapping`, as a start does, and the control server tells its agent to read its plan, so the agent's next run makes the user's account (login, keys, sudo). The claim is audited as `vm.create` with `from_pool`, and the progress log shows it. The claim reserves the user's volumes in its transaction, and its job makes the ones that don't exist yet and attaches them to the running instance (`volume-attach`); the agent gets no bootstrap run until then. A claimed server stopped before its job ran keeps waiting, and its next start attaches the volumes, taking the claim so only one job attaches them, to the stopped instance (or provisions it again in place where the provider can't attach) before it starts it. A create whose home would be fresh, because the home volume is on another server (§7.9.3), doesn't claim and provisions a server as usual, since a pool server has no fresh home to mount. A provider that can't attach a volume to a running server, as the Docker example, gets the claimed server provisioned again in place: its instance is destroyed and a new one is created with its volumes, and from then on creates of that provider's templates don't claim and its pools don't fill. What a provider answers about `volume-create` and `volume-attach` is kept in the database, so it outlives a restart; an unsupported answer is asked again a day later. Fetching secrets, dotfiles and the repo clone join the claim with those features (§7.4.1 step 6).
- **Refill.** A refill runs every minute and after each claim. It terminates pool servers that failed or stopped, whose agent is missing (§7.6.5), are older than the max age, come from a template version a claim wouldn't take, run in another region, or are past the pool's target now (those still booting first, newest first, then the oldest ready). It then creates servers up to the target, unless the pool budget is spent, the template's provider is degraded (§7.3.4), or the template installs the agent with `cloud_init` without an https `server.public_url` (the warm pools page and "Needs attention" show that as why the pool can't fill). At most 5 pool servers are being created at once across all pools. A pool whose servers failed 3 times in a row can't fill: it boots one server at a time until one becomes ready, and shows on "Needs attention" (§14.6). Turning a template's pool off terminates its servers.
- **Cost.** Unclaimed pool servers are billed to the pool, not to any user (§7.21.2). The pool budget (`quotas.pool_budget_cents`, cents a month; `off`, the default, has no limit) caps what they cost each UTC month: once it is spent, pools stop booting new servers until the month resets or the budget is raised. Servers already warm stay and can be claimed. A spent budget shows on "Needs attention" and the fleet page, and is audited once each UTC month as `pool.budget_exhausted` by the system, with the budget and the spend. A claimed server counts against its user from the moment it is claimed (§7.21).
- **Admin.** The warm pools page (§14.6) and `GET /api/admin/pools` list each template's pool: its target now, its ready and booting servers, the oldest ready server's age and its cost this month, with the pool budget. `GET /api/admin/pools/{template}/servers` lists a pool's servers. `tidepool pools list` prints the pools.
- **Jobs.** Each template decides whether jobs can claim from its pool (§7.31). Jobs claiming from pools are not built yet.

### 7.6 Agent

The agent is the same Go binary as the server, run as `tidepool agent`. It is built for Linux `amd64` and `arm64`.

#### 7.6.1 Responsibilities

- Join the control server and hold its identity (§7.4.4).
- Keep the tunnel open in `tunnel` reachability mode (§7.6.2).
- Report activity for the idle timer (§7.7).
- Mount and unmount the home and data volumes, and run network filesystem mount scripts (§7.9).
- Create user accounts with the UIDs and GIDs the control server assigns.
- Fetch secrets from secret stores (§7.19).
- Run the setup script, dotfiles, repo clone and devcontainer build, reporting each to the progress log.
- Record direct sessions and upload the recordings (§7.12).
- Show termination notices in open sessions (§7.22).
- Run jobs and collect their artifacts (§7.31).
- Push home directories in sync storage mode (§7.9.5).
- Forward the gateway's connections to the agentless hosts assigned to it, when an admin has marked its host as a relay (§7.35.12).
- Report its sshd host keys, at bootstrap or enrollment and when they change (§7.11.7).
- Run sshd where no service manager does (§7.3.5), and install it when it is missing there. The agent leaves sshd to a service manager when PID 1 (`/proc/1/comm`) is one: `systemd` with `/run/systemd/system`, `openrc-init`, `init` with OpenRC's `/run/openrc/softlevel` or sshd's init script (`/etc/init.d/ssh` or `/etc/init.d/sshd`), `runit`, `s6-svscan` (s6 and s6-overlay) or `supervisord`. It then only reloads sshd after the `sshd` step, and when sshd isn't running logs a warning and says in the step's detail that sshd is left to that service manager. Files alone prove nothing, since a container's `/run` outlives its processes and images touch OpenRC's `softlevel`: any other PID 1, such as `tini`, `docker-init`, `dumb-init`, `catatonit` or the agent itself, leaves sshd to the agent. Elsewhere, as in a container under `tini`, the `sshd` step installs `openssh-server` when the machine has no `sshd`, with the first package manager it finds of `apk`, `apt-get` (after `dpkg --configure -a`, which finishes an install an earlier attempt left halfway, and waiting up to 60 seconds for apt's lock), `dnf`, `microdnf`, `yum` and `zypper`, failing with a message when there is none. The install has 10 minutes of its own on top of the step's 2, since a package manager killed halfway breaks its database. Once sshd trusts the SSH CA, the step starts sshd as a daemon (`sshd -E <state dir>/sshd.log -o PidFile=/run/sshd.pid`), after making host keys with `ssh-keygen -A` and `/run/sshd` when they are missing, and waits up to 10 seconds for the pid file to name it, so an sshd that exits at once, as one that can't listen, fails the step with the end of its log. sshd logs to that file, emptied at each start and once it passes 1 MiB, since a container has no syslog; a failed start's step error and the agent's warnings carry its end. sshd leaves the agent's process, so the init reaps it and an agent that upgrades or restarts finds it still running. Only once the whole step has succeeded does the agent write a marker in its state folder and keep sshd running: from then on, and at once when an agent starts and finds the marker, so direct SSH works while the control server can't be reached (§7.6.6), the agent checks every 5 seconds that the pid file names a live process named `sshd` (a container's stopped sshd leaves its pid file behind) and starts sshd again when it doesn't. The first start after the agent starts is logged as such; a later one, meaning sshd stopped, is a warning, and the agent then waits after each start as its tunnel's backoff does (§7.6.2), from 1 second doubling to 1 minute, until sshd has stayed up for a minute. A step that fails partway, or an install that fails, leaves no marker, so a restarted agent never starts sshd before it trusts the CA.

#### 7.6.2 Tunnel

In `tunnel` mode the agent opens an outbound connection to the control server over TLS with its client certificate, and keeps it open, reconnecting with backoff. The gateway reaches the server's sshd and preview ports through this tunnel. Because the connection is outbound, a server needs no open ingress port. In `private_network` mode there is no tunnel and the gateway connects to the server's private address (§7.10). The tunnel of an agent that is a relay also carries the gateway's connections to agentless hosts (§7.35.12).

- **Wire format.** The tunnel is a WebSocket, `GET /agent/tunnel` on the agent listener (§13.12), whose binary messages carry a yamux session. The control server opens a stream for each connection the gateway makes through the agent; the stream starts with a header naming a port on the server's loopback, the agent connects to it and answers whether it could, and the bytes then flow. When the keys agents trust change in a rotation (§8.7.4), the control server opens a `refresh` stream on every tunnel, which the agent answers and then reads its plan again for the SSH CA's keys and the TLS CA bundle. A refresh that fails is tried again twice, after 5 and 10 seconds, while the tunnel stays open, and one that never succeeds is logged as a warning; an agent that refuses it, as an older one does, reads them when its next tunnel opens. A warning before an idle or lifetime action (§7.22) opens a `notice` stream, whose header carries the line (at most 1 KiB), which the agent answers and writes to its direct sessions' terminals; an older agent refuses it, and the warning reaches only the gateway's sessions. Before a stop or terminate of a server with a network home (§7.9.6), the control server opens an `unmount` stream, which the agent answers; the control server then writes the request, a 4-byte length and a JSON object of at most 2 MiB with the owner's account and the network home's settings, its unmount script and the owner's credentials, as the plan carries them (§7.9.6.1), so the agent needs nothing it kept from its plan; the agent runs the unmount script within 2 minutes and writes its result (whether it succeeded, the end of its output and its error, at most 32 KiB) before closing it; an older agent refuses it, and the stop or terminate goes on. Re-applying home files (§7.9.2.1) opens a `home_apply` stream, whose header says whether to write or only to say what would be written; the agent answers it, a confirmation then sends the preview it holds to as JSON (at most 1 MiB), and the agent applies the owner's home seed and writes its result as JSON (at most 4 MiB) before closing the stream, all within 10 minutes. The agent opens one control stream when it connects, for its messages to the control server: first one hello naming its version and architecture and any upgrade it couldn't make (§7.6.4), and later its bootstrap's reports (`step` and `bootstrap`, §7.4.1), its heartbeats (`heartbeat`, §7.6.3), sshd host keys (`host_keys`, §7.11.7) and a network home it mounted again, or couldn't, outside a run (`home`, §7.9.6). Each header and message is a length-prefixed JSON object of at most 4 KiB (64 KiB for a message), and each message type has a lower limit of its own: 8 KiB for `step`, 2 KiB for `bootstrap`, 4 KiB for `heartbeat`, 16 KiB for `host_keys` and 8 KiB for `home`, of which one per tunnel is taken (§7.9.6). The agent breaking the protocol, such as by opening a second stream, a stream that isn't its control stream, a second hello, a message of a type the server doesn't know, one over its type's limit, one that isn't valid JSON or that its type refuses (as a step or status the server doesn't know), or more than 16 messages at once and one more each second, counted for the agent across its tunnels so that reconnecting doesn't refill them, closes the whole tunnel, and so does an answer to a stream that isn't valid JSON, a yamux frame of a version or type yamux doesn't know, or pings beyond 4 at once and one more each 7.5 seconds. The tunnel is dialable, and replaces the agent's earlier one, only once the agent has said hello, which it must within 10 seconds of the tunnel opening. Strings the agent sends are logged cut to 128 bytes.
- **Limits.** A tunnel holds at most 64 streams the control server opened, and the agent refuses more, and the one control stream the agent opened. The 64 bound the streams the agent holds open: it counts a stream free before it sends its end, or once it reads the control server's, so it doesn't refuse a stream the control server counts room for. The exception is a stream the agent hasn't read for 15 seconds after the control server's end, as when its local service stopped reading: the control server counts it free first, and the agent's count can keep it until the tunnel ends. Since a stream's handler can outlive its place among the 64, as when the local service ignores the end, the agent also runs at most 128 stream handlers at once, which bounds its local connections; past either bound it refuses the stream. Each stream's receive window is 256 KiB, at most 4 streams wait to be accepted, both sides ping every 30 seconds so a tunnel whose network went away ends, a stream closed on one side lives at most 15 seconds more, and keeps its place among the 64 until it is gone, a stream's header must arrive within 10 seconds, and the control server waits at most 15 seconds, or until the gateway gives up, for the agent to connect a stream. A stream's connection on the agent's side is closed when the tunnel ends, and 15 seconds after one direction ended if the other hasn't.
- **One per agent.** An agent has one tunnel; a newer one closes the one before, as one left behind when the agent's network changed. The tunnel counts as one of the agent's 4 connections (§7.4.4). The control server records the address each tunnel comes from, and audits `agent_tunnel.replace` when a tunnel replaces one from another address and `agent_tunnel.address_change` when a tunnel comes from another address than its certificate was issued to, since either can be a copied certificate; each pair of certificate and address is audited once.
- **Open limits.** An agent opens at most 5 tunnels at once and one more each 10 seconds, counted by the agent its certificate names rather than by the certificate, so a renewal doesn't start the count over. A tunnel past that is refused with `429 tunnel_rate_limited` and a `Retry-After` of the seconds until the next one, rounded up, before the WebSocket opens, so its hello isn't read and nothing is written. The agent's backoff stays within the limit even when each of its tunnels closes as soon as it opens and each wait is as short as its jitter allows, so an agent whose network drops is never refused. The audits an agent's tunnels write (`agent_tunnel.replace`, `agent_tunnel.address_change` and `agent.upgrade_failed`, §7.6.4) are at most 10 at once and one more each 6 minutes per agent. One past that is logged and held, each distinct audit once however often it is left out, and the agent's later tunnels record the held ones, oldest first and at the time they happened, as the budget allows, each counting in `suppressed` how many are still held; a replace held this way is recorded even when later tunnels come from the same address. At most 32 audits are held for an agent and 4,096 in all; one past that is logged and not counted as audited, so a later tunnel tries it again. The control server keeps these budgets and the message budget for at most 10,000 agents each, drops an agent's once it has refilled, and when full makes room by dropping the one closest to refilled.
- **Certificate.** A tunnel is one long request, so the control server closes it when the certificate it opened with is revoked (renewal, joining again, termination) and when that certificate expires. The agent renews at half the certificate's lifetime while the tunnel stays open, and once the renewal succeeds reconnects with the new certificate; a renewal that fails leaves the tunnel open and is tried again on a backoff of its own. A certificate the server refuses is dropped, and the agent joins again with the join token it reads then (§7.4.4). A join token the server refused as invalid is not sent again until the file holds another one. A new identity the agent can't save is kept in memory and saved again later, since the server has revoked the one before. A stored identity that doesn't parse, or whose key and certificate don't match, is dropped; one that can't be read for another reason is kept and read again after the backoff. Since renewing revokes the old certificate at once, an agent that never gets the renewal's answer is left with a revoked certificate and needs a new join token; a later change may revisit this, for example by revoking the old certificate only at the new one's first use.
- **Backoff.** After a failure the agent waits from 1 second, doubling to at most 1 minute, each wait jittered to between half and all of that, and starts again from 1 second once a tunnel has stayed open for a minute, so a tunnel the server keeps closing, as for two agents sharing one identity, is retried ever more slowly. A `Retry-After` the server sends, as with a tunnel refused for opening too often or a renewal refused for renewing too often (§7.4.4), is honored when longer, up to an hour. Each join, renewal and tunnel connection gives up after 30 seconds, and the agent follows no redirect.
- **Running it.** `tidepool agent` takes `--agent-url` (`server.agent_url`), `--ca-file` (the TLS CA bundle user-data carries, read again before each connection), `--join-token-file` (read each time the agent joins, so a fresh token placed there is picked up) and `--state-dir` (default `/var/lib/tidepool-agent`), where it keeps its key and certificate in one file (mode 0600), replaced whole, and the TLS CA bundle the control server last sent (`ca-bundle.pem`, with the SHA-256 of the CA file beside it in `ca-bundle.ca-file.sha256`). The saved bundle is what the agent trusts: the CA file's roots count only while no bundle is saved, or once the file has changed since it was, as a start's fresh user-data changes it (§8.7.4), or the matching `TIDEPOOL_*` variables. A state directory open to other users is made private at startup; one that is a symbolic link or belongs to another user is refused.

#### 7.6.3 Activity reports

The agent sends a heartbeat over the control stream when its tunnel opens and every 30 seconds after. It always counts the open SSH and mosh sessions, and, as the template enables them, it names when a terminal last had input or output (`input`), and the CPU's use over `agent_load.window` and which of `agent_load.processes` are running (`agent_load`). The control server drops a heartbeat that comes sooner than 10 seconds after the last, records `agent_last_seen_at` on each, and records `last_activity_at` when an enabled signal shows activity (§7.7.1): an open session, input within the idle timeout, the CPU above `agent_load.cpu_percent`, or a listed process. It records the heartbeat's time, except when input alone is the activity, when it records the input's own time (never later than the heartbeat), so the idle timer counts from the input; `last_activity_at` never moves back. Both, and the agent's version from its hello, are in the server's API (§13.2); a version that isn't 1-64 letters, digits and `. + _ -` is stored as none. The idle timer reads `last_activity_at` and `agent_last_seen_at` (§7.7), and the "agent missing" flag `agent_last_seen_at` (§7.6.5). Heartbeats over the API (`POST /agent/heartbeat`), for `private_network` servers that have no tunnel, come later.

#### 7.6.4 Upgrades

The control server serves the agent binary matching its own version. When an agent sees that the server's version differs from its own, it downloads the new binary, checks its signature against the control server's CA, replaces itself and restarts. Open gateway sessions are not interrupted: sshd owns them, and the agent restarts beside them. Open direct sessions, under every policy, `off` included, wait for the new agent and go on, since the agent records them (§7.12): each holds still while the agent is away, and the new agent resumes it when it comes back within 60 seconds. A file transfer, and a session the new agent doesn't resume in time, ends with `tidepool: the Tidepool agent that records this session stopped, so the session ended` and an incomplete recording.

- **Binaries.** The image holds the agent binaries for Linux `amd64` and `arm64` under `/usr/local/lib/tidepool/agent/linux/<arch>/tidepool`, and `/usr/local/bin/tidepool` is a link to the one of its own architecture, so the image holds each binary once (§15.2). `TIDEPOOL_AGENT_BINARIES_DIR` names another folder of the same layout, for builds outside the image and tests; a server on Linux serves its own executable for its architecture when the folder has none. At startup the server hashes each binary and signs it with the key of the TLS CA that issues the listener's certificate, the retiring one during a rotation (§8.7.1), and signs them again when that changes, as the retiring CA is retired (§8.7.4). `GET /agent/download?arch=` on the main listener serves it without credentials for the cloud-init install mode (§7.4.3), and `GET /agent/binary?arch=` on the agent listener with the agent's certificate; both answer with the binary's version, SHA-256 and signature in the `Tidepool-Agent-Version`, `Tidepool-Agent-Sha256` and `Tidepool-Agent-Signature` headers, `Cache-Control: no-store` and its length, and stream it from disk, each write of 64 KiB within 30 seconds and the whole within 10 minutes. The two routes have separate limits (`429 too_many_downloads`): `/agent/download` allows 2 downloads at once from one client address, an IPv6 address counted by its `/64`, and `/agent/binary` 1 at a time per agent certificate, as many agents can share an address; each allows 64 in all. An architecture the server has no binary for answers `404 agent_unavailable`. No URL is configurable through the API or the UI.
- **When.** Every answer of the agent listener names the control server's version in `Tidepool-Version`. An agent whose version differs in any way, downgrades included, upgrades right after its tunnel opens and says hello, the tunnel serving the gateway meanwhile, and again when a trial ends (below) if the version it was told differs from its own; a control server is upgraded by a restart, which closes every tunnel, so agents see the new version at once. A control server logs each tunnel whose agent runs another version.
- **Checks.** The agent downloads from the agent listener only, never from a URL it is given. It refuses a binary whose version isn't the server's, whose signature doesn't verify against any TLS CA root it trusts (the bundle the control server sent, and its CA file as §7.6.2 says, §8.7.4), whose hash doesn't match, that is larger than 256 MiB, or that doesn't run `version` within 10 seconds and print that version. A binary whose hash is the running agent's own isn't installed.
- **Replacing.** The binary is written to a temporary file in the folder of the agent's own (its symbolic links resolved), given the running binary's mode and, where the agent may, its owner once its hash matches; the running binary is kept beside it as `<binary>.old`, the state directory records the upgrade, and the new binary is renamed into place. Unless the agent is stopping, when it puts the old binary back, it then runs the new one in its own process (exec) with the same arguments and environment, every file descriptor but stdin, stdout and stderr closed, so it needs no service manager: in a container the agent stays the init's child.
- **Trial and rollback.** The new agent is on trial until a tunnel has stayed open for a minute, when it removes `<binary>.old`. It puts the old binary back and runs it when it exited or crashed during its trial (it finds the trial started and not ended cleanly when it starts again), or when the control server refuses its tunnel with a `4xx` other than `401`, `408` and `429`, which arrives over a TLS connection the agent verified. A TLS or handshake failure, a control server that is down or unreachable, a timeout or a `5xx` doesn't roll back and isn't recorded, as a network attacker can cause any of them; the agent keeps retrying with its backoff (§7.6.2). A binary that crashes before it starts its agent is not caught; the `version` check before installing it stands in.
- **Failures.** A download that fails for a reason that may pass (the network, a timeout, a reset, a `429`, whose `Retry-After` it honours, a `5xx` or any other answer but `200`) isn't recorded or reported: the agent tries again in the same tunnel on a backoff of its own, from a second to 15 minutes. A failure the agent found itself (the signature, the hash, the version, the `version` run, or installing it) and a rollback are logged by the agent and reported in its next tunnel's hello (`upgrade_target` and `upgrade_error`), which the control server logs, auditing it as `agent.upgrade_failed` with both versions, the architecture and the reason, cut to 128 bytes, the first time a certificate reports that target and reason, within the agent's budget for its tunnels' audits (§7.6.2). The agent reconnects at once after such a failure to report it. It doesn't try the same binary again for an hour, or the same version when the failure came before the binary's hash was known, and tries again when the hour ends, without waiting for another tunnel; a binary that is a different one is tried at once. At startup the agent removes downloads a crash left beside its binary; a crash after it recorded an upgrade and before the new binary was in place counts as no upgrade, as that binary never ran. A server's agent installed from a read-only binary, such as the Docker example's `mounted` agent (§7.3.5), can't upgrade and reports so.

#### 7.6.5 Tampering

A user with root on a server can stop or change the agent. Gateway sessions are recorded on the control server and are not affected. Direct sessions are recorded by the agent and so are best effort: when a server's agent stops sending heartbeats while it is `running`, the server is flagged "agent missing" in the UI and an audit event is written. The control server checks every 30 seconds: a `running` server whose agent hasn't been seen for three heartbeat intervals (90 seconds, counted from the later of when the agent was last seen and when the server became `running`, and never from before the control server started, so a restart doesn't flag every server; the offline grace (§7.6.6) still counts from when the agent was last seen) is flagged (`vms.agent_missing_at`), once, audited as `vm.agent_missing` by the system with when the agent was last seen and noted in the progress log. The next heartbeat or tunnel from its agent clears the flag, audited as `vm.agent_returned`; a change of state clears it too. The flag shows as `agent_missing` in the server's API (§13.2), as an "agent missing" badge on the server's page, the servers list, the home page's cards and the fleet page, and in `tidepool info` and `tidepool list`.

Root on a server can change, drop or forge that server's direct sessions and recordings, and so can the session's own user for what the recorder reads from the session's environment, such as the key fingerprint it reports (§7.12). The user can't skip the recorder: the account's login shell is Tidepool's, which reads none of the user's files and runs the recorder for the forced command the agent writes, and the recorder finds the account's shell, `sftp-server` and `mosh-server` only in root's files and folders (§7.9.2). The control server holds the line around them: an agent writes only direct sessions (`path` `direct`) of the server its certificate names, for that server's owner and the owner's login there, never a gateway session or another server's, and a direct session's recording only grows from where the control server's copy ends, never past 1 GiB.

> **⚖ Trade-off.** Recording of direct sessions can be defeated by a user with root on the server. We accept best-effort recording with a visible flag rather than taking root away from developers or forbidding direct access everywhere. Templates that need recording on every session turn direct SSH/mosh off (§7.10).

#### 7.6.6 Offline behavior

When the agent loses contact with the control server, the server keeps working: direct sessions continue, recorded under the policy and keys of the last plan the agent read (kept in its state folder), and the agent buffers activity reports and recordings to upload when it reconnects (§7.12). The control server does not apply idle actions to a server it cannot reach until the template's offline grace has passed: a running server whose agent hasn't been seen for three heartbeat intervals (90 seconds) can't be reached, and its idle action waits until `agent.offline_grace` has passed since the agent was last seen. Lifetime actions don't wait. Each template sets the offline grace (default 6 hours) and the offline action (default: the agent stops the server itself, by powering it off from inside, after the grace). A template can set the offline action to `none`.

The agent's plan (§13.12) carries the offline grace and action, which the agent keeps in its state folder, so an agent that restarts while offline still knows them. When the action is `stop` and the agent has had no tunnel for the grace, counted from its last tunnel or its own start, it powers the server off: with `poweroff` when PID 1 is a service manager, and otherwise, as in a container, by sending PID 1 `SIGTERM`, which it also does when `poweroff` fails. It checks each time a connection attempt fails, and does so once. The control server, once a `running` server's agent has been missing for the grace and 5 minutes more, asks the provider for its instance's status (`vm.offline_check`, at most every 5 minutes for a server); an instance the provider reports stopped was powered off by its agent, and the server is marked `stopped`, audited as `vm.stop` by the system with the reason `agent_offline` and the grace, with a feed entry and a progress line that say its agent was offline. The status check waits while the provider is degraded (§7.34.4); an instance still running changes nothing.

### 7.7 Inactivity, lifetime and termination

#### 7.7.1 Activity signals

Each template chooses which of these signals keep a server active:

| Signal         | Counts as active when                                                                                    |
| -------------- | -------------------------------------------------------------------------------------------------------- |
| Open sessions  | Any SSH, mosh, web terminal or job session is connected, or a port forward is open, even with no input.  |
| Recent input   | A session has had input or output within the idle timeout.                                               |
| Agent load     | The server's 5-minute CPU average is above 10%, or a process on the template's process list is running. |
| Preview traffic| A request or connection went through one of the server's previews (§7.18).                              |

The defaults enable all four. The idle timer resets on any enabled signal.

The control server sees two sources. The agent's heartbeats (§7.6.3) report the sessions sshd and mosh-server hold, terminal input and output, and the agent load. The gateway reports every session it opens to a server (SSH, web terminal, mosh through the gateway and ProxyJump's) and every port forward: a `direct-tcpip` or `forwarded-tcpip` channel while it is open, and a remote forward (`tcpip-forward`) from when the server answers that it granted it until it is canceled or its connection ends (one asked for without a reply counts for nothing). These count as open sessions while open, and the data each way through a session or a forwarded channel counts as recent input; a session or forward closing counts as activity at that moment, so the idle timer runs from when the last one closed. The gateway's view is kept in memory, since a restart closes every gateway session; it is recorded in `last_activity_at` (§13.2) when the first session or forward to a server opens, at each timer check and as the control server stops, never moving it back. Job sessions and preview traffic count once jobs (§7.31) and previews (§7.18) arrive.

#### 7.7.2 Timers and actions

- **Idle timeout:** default 1 hour. When it passes with no activity, the template's **idle action** runs: `stop` or `terminate`.
- **Max lifetime:** default 24 hours from reaching `running`. When it passes, the template's **lifetime action** runs: `stop` or `terminate`.
- **Warnings:** default 15 minutes and 1 minute before either action, and before a pause ends (§7.22).
- **Extend:** users who may pause a server (§7.8) can also extend its current lifetime, by a duration they choose, within the template's `extend` rules: `extend.allowed` (default `true`) turns extending on or off, and `extend.max_total` (default 24 hours, at most a year) caps what one lifetime's extensions add up to. A lifetime that ends begins the next one with no extension. An extension of a server whose lifetime hasn't begun (it hasn't run, or its lifetime action stopped it) is refused. Admins may pass both rules, as an override (§7.8), but no lifetime's extensions add up past 100 years.

A stopped server's own timers stop. When a template's idle action is `stop`, its lifetime action still terminates a stopped server whose lifetime passes, if the lifetime action is `terminate`.

The idle timer runs while a server is `running`, from the later of its last activity and when it last became `running`, so each start begins it again. The lifetime counts from the first time the server became `running` (`lifetime_started_at`, §10.1) and keeps counting while it is stopped: when it passes on a stopped server a `terminate` action runs and a `stop` action does nothing. A lifetime action that stopped the server ends that lifetime, and the next start begins a new one; a user's or the idle action's stop doesn't. When both timers have passed, the lifetime action runs. The timers use the template version the server was made from (§7.28).

Tidepool checks the timers at startup, when the earliest one runs and at least every 30 seconds. An action moves the server to `stopping` or `terminating` and enqueues the same `vm.stop` or `vm.terminate` job a user's stop or terminate does, after checking in the same transaction that it is still due, so a session that opened meanwhile holds it. It is audited as `vm.stop` or `vm.terminate` with `system` as the actor and the reason (`idle`, with `idle_timeout`, or `lifetime`, with `max_lifetime`), and shown in the activity feed as `stopping  idle for 1h` or `terminating  reached its lifetime of 1d`. Sessions still open when the server stops or terminates aren't treated specially: the provider's stop ends them, and they end as `target_closed`; the warnings before an action are §7.22's. An action never runs before its first warning: one none of whose warnings was sent, and whose deadline is nearer than a warning time, as when the control server was down or a pause ended past the deadline, has the longest warning due sent at once and runs that long later, with the shorter warnings following.

A pause that ends after the idle timeout or the lifetime would have passed holds the timer until it ends, also when it is removed early, so the warnings sent for the pause's end still stand.

### 7.8 Pausing auto-termination

A server's owner, an admin, and once sharing arrives (§7.17.1) a user granted `pause` on the server, can pause it. A pause:

- holds the idle timer, and the max-lifetime timer when the template's `pause.holds_lifetime` is set (the default), until it expires or is removed;
- has an expiry, chosen by the user up to the template's longest pause (`pause.max`, default 24 hours): an expiry time or a duration, or with neither for as long as is allowed: the longest pause, or what `pause.max_total` leaves when that is less (an admin's still asks for the longest pause);
- counts toward the most time the server may spend paused, `pause.max_total` (default 7 days), in its current lifetime and in the current calendar month (UTC), counting a pause in force up to its expiry: a pause with an expiry or a duration that would pass either is refused, not shortened, with how much it leaves, and so is one with neither when nothing is left;
- is shown on the server's card and detail page with its expiry and who set it, and warned of before it ends (§7.22); removing a pause early can bring the idle or lifetime action forward to its deadline without the paused server's warnings starting over, and one whose deadline has passed then runs at once, while a pause that expires on its own gets the warnings as usual;
- is recorded in the audit log (`vm.pause`, `vm.unpause`) and the activity feed, and sent as an event once integrations arrive (§7.32).

A server can be paused in any state but `terminating`, `terminated` and `failed`, also when it is stopped (where it holds a lifetime that keeps counting) or still being made, and on create (`pause` on `POST /api/vms`). Pausing a paused server replaces its pause, with a new expiry up to the longest pause from now; renewing pauses this way is bounded by `pause.max_total`, so a server can't stay paused past it however often its pause is renewed. `pause.max` and `pause.max_total` are each at most a year, and saving a template version where pausing is allowed refuses a `pause.max` larger than its `pause.max_total`; a version saved before that rule still loads and is used as above. Templates can force pause settings (a fixed longest pause, or not holding the lifetime timer) or turn pausing off (`pause.allowed`).

The timers count none of the time a pause held them, so when a pause expires or is removed they resume where they were: a server paused with 20 minutes of idle time left has 20 minutes left when its pause ends. While a pause is in force each timer's time already counts the pause up to its expiry, so the API and the pages show when each action runs if nothing changes. Activity during a pause still resets the idle timer. The warnings before an action (§7.22, M7.3) come before these times; a server already past its idle timeout when its pause expires gets the normal warnings before its action runs, which M7.3 makes sure of.

Admins acting as admins may pass the template's limits: pause where pausing is off, for longer than the longest pause or past `pause.max_total`, and extend where extending is off or past `extend.max_total`; no pause ends more than 100 years ahead, even an admin's. Each override is audited with `override: true` and the limits it passed (`limit`, such as `pause.max=1d`, comma-separated when several), the pause records it, the activity feed says "(admin override)", the API answers with `override` and `limit`, and the CLI and the UI say it is an override.

A paused server still counts toward concurrent servers and its cost still accrues (§7.21), but the time it spends paused doesn't count toward the server-hours quota.

Pausing again extends the row of the pause in force rather than adding one, and the pauses no timer or quota reads any more (ended before the current month and before the server's lifetime began and it last reached running, or of a terminated server) are deleted, so a server's pauses stay few. Replacing a pause is audited with the pause it replaced (`replaced_set_by`, `replaced_expires_at`, `replaced_override`), and removing one with whether it was an override.

### 7.9 Persistent storage

#### 7.9.1 Overview

Every user has a **home** that follows them to their servers, and every named server can keep a **data volume** across terminate and recreate. The template's home storage mode decides how the home follows the user, because block volumes cannot move between providers or regions.

#### 7.9.2 Users on servers

The control server assigns each user a stable UID and GID when they are invited, starting at 10000 (`users.uid_base`, configurable) and never reused. The agent creates the user's account with those ids on every server, so files on a home or data volume keep their owner everywhere.

The account's login is the user's username when it is a portable Linux name (`^[a-z_][a-z0-9_-]{0,31}$`) that images don't use for their own accounts (such as `root`, `ubuntu` or `ec2-user`) and that doesn't match `^u[0-9]+$`; otherwise it is `u<uid>` with the user's own uid. A username such as `u10005` is never used as is, since it would be another user's `u<uid>` and give both the same principal (§7.11.3). The control server decides it. The account gets a group of the same name and id, a home in `/home`, Tidepool's login shell, and the password `*`, which no password matches but isn't locked, since sshd without PAM refuses even a certificate's login to a locked account (`usermod -p '*'`, or an edit of `/etc/shadow` where there is no `usermod`). Only a password field that is empty, `!`, `!!` or `!*` is replaced; a hash, even one locked with `passwd -l`, stays. The template's `sudo` (default `true`) gives the owner passwordless sudo, as a line in `/etc/sudoers.d/tidepool` (mode `0440`, checked with `visudo` when the image has it). Unlike the server's other settings, which keep the template version it was created with, `sudo` is read from the template's current version at each start, so turning it off takes the line away from existing servers on their next start; a template that can't be read fails the plan rather than give sudo. An account or group of that name with other ids, or ids another name holds, fails the step.

- **Login shell.** Every account's login shell is Tidepool's, `/usr/local/bin/tidepool-shell`, a link to the agent binary that the agent lists in `/etc/shells`. It reads no file of the user's. For the forced command of a direct login's key (§7.12) it runs the session recorder in its own process. Every other login, such as the gateway's (which the gateway records), `su` or cron, runs the account's own shell with the same arguments. The account's own shell is bash when the image has it and sh otherwise. The agent names it in `/etc/tidepool/shell` (root's, mode 0644), and the login shell and the recorder read that file only when root owns it and nobody else may write it. An account that existed before keeps its shell there, and the agent makes Tidepool's shell its login shell (`usermod -s`, or, where there is no `usermod`, an edit of `/etc/passwd` under the lock the account tools take, `/etc/.pwd.lock` as `lckpwdf(3)` takes it) each time the account step runs or the plan carries direct keys. The forced command comes from the agent's root-owned keys file, and sshd hands it to the login shell as is, so the choice rests on nothing the user controls. A bash or zsh login shell would instead read the user's own files first (`~/.bashrc`, which Debian's bash reads for sshd, or `~/.zshenv`), and one line there could skip the recorder or change the `PATH` it runs with.

Homes are a fixed size set by the admin (default 20G). Encryption at rest is whatever the provider offers.

#### 7.9.2.1 Seeding a new home

When a user's home is created for the first time, the template's **seed mode** decides where its contents come from. A template uses one of two modes:

- **`files`** - the home is built from files, in this order, with a later source winning when two set the same path:
  1. the template's **home files**, edited by admins in the template editor (this replaces a separate `/etc/skel`-style skel);
  2. the user's own **home files**, edited in their Account page;
  3. the user's **uploaded archives**, each a tar, gzipped tar or zip unpacked into the home, oldest first.
- **`volume`** - the home starts as a copy of a seed snapshot: the template's admin snapshot, or, when the template allows it, one of the user's own saved home snapshots. Seed volumes work in `block` home mode only (§7.9.3), because snapshots are tied to a provider and region; template validation refuses `volume` with other modes. The template's `home_seed.snapshot` names an admin's snapshot of a home by its Tidepool id (§7.29): a create that makes a new home volume restores it from that snapshot, at least the snapshot's source size, and a create in another provider or region than the snapshot's, or whose snapshot isn't an available admin's snapshot of a home, is refused with 400 naming the problem. A home volume that exists already keeps its contents. With `user_snapshots`, users restore one of their own home snapshots into their home (§7.29); without a seed snapshot a new home starts empty.

After either mode, every new home also gets:

- the user's dotfiles or setup hook (§7.20.1);
- the user's keys for direct SSH, when the template allows it, which the agent keeps in its own root-owned keys file rather than in `~/.ssh/authorized_keys` (§7.12);
- the user's chosen login shell (for example bash, zsh or fish), installed if missing and set.

**Home files.** Each file has a path relative to the home, a mode, and its content, which is either text typed in the UI or a secret ref (§7.19) whose value the agent fetches at write time, so Tidepool never stores it. Until secret refs arrive, a file with one is refused. Text content can use these variables, and a missing value renders as empty: `{{user.username}}`, `{{user.name}}` (the display name, or the username when none is set), `{{user.email}}`, `{{server.name}}`, `{{server.region}}`, `{{template.name}}` and `{{tidepool.url}}`; any other `{{...}}` is left as it is. A path is relative, of at most 1024 bytes and 255 per name, without `.` or `..` parts, empty parts, a leading `/`, or control characters. A mode is octal, `0644` by default, with permission bits only: setuid, setgid and sticky bits are refused. A template's home files are its `home_files` field, a list of `path`, `mode` and `content`, so each version keeps its own, and admins edit them on the template editor's Home files page or with `PUT /api/admin/templates/{id}/home-files`, which publishes a version as the editor does. A user's own are in the Account page's Home files tab and `/api/me/home-files`. A template, and a user, has at most 100 home files of at most 64 KiB each and 256 KiB in all.

**Archives.** A user uploads archives in the Home files tab or with `POST /api/me/home-archives`. Each is checked when it is uploaded and read again when it is unpacked: at most 50,000 entries and 2 GiB unpacked, each archive on its own, and an entry's path follows the home files' rules. Every file in it is read to its end, so damaged data, or a zip entry whose checksum or size is wrong, is refused. A zip whose central directory holds more than 50,000 records, is larger than they could be, or isn't just before its end record (as in a zip with data before it), is refused before it is read, and an archive whose files decompress to more than 100 times its size, plus 1 MiB, is refused too, so a very sparse archive needs to be a plain tar. Only files and directories are unpacked; links, devices and entries whose path leaves the home are skipped and listed, setuid, setgid and sticky bits are dropped, and a file without a mode gets `0644`. A user has at most 100 archives. A user with 100 archives, or 200MB of them, is refused before the upload is read, and again when it is stored. An upload is spooled to a temporary file while it is checked and stored in pieces of at most 1 MiB, so the control server never holds an archive whole in memory; a user uploads one archive at a time, and the control server takes 4 uploads at once (`429 upload_busy`).

**When they apply.** Home files and archives are applied when a home is new, never again on their own, by the bootstrap's `home_seed` step after the account exists. A home volume is new until a run with it succeeds, and so is a server's own home (a fresh home, or the instance's disk on a provider without volumes); homes that existed before seeding count as seeded. In `sync` mode (§7.9.3) the step runs once per server, after `sync_restore`, and writes only when the restore found no saved home and the server holds the write lease: a reader, as a `snapshot_copy` one, never pushes what it would write, so its home doesn't count as new, and its run doesn't mark the server seeded, so the server's first run as the writer asks again. In `network` mode (§7.9.6) the step runs once per server too, after `network_mount`, and writes only when the mount script said the home is new, or when the step made a temporary local home whose folder was missing or empty; a run that got a temporary local home doesn't count as seeding the server's home, so the run that later mounts the network home asks the mount script again. A mount outside a run (§7.9.6) never seeds, but the agent keeps a network home it found new in its state folder until a `home_seed` step runs on the network home, so the server's next run seeds it if the server isn't seeded yet. A home volume made from a snapshot (a restore, a `snapshot_copy` home, or a template's seed snapshot) holds a home's files already, so it counts as seeded when it is made and the step never overwrites it. Users re-apply them on demand from the server's page or with `tidepool home apply` (`POST /api/vms/{id}/home/apply`, the owner only, on a running server), which shows which files would be overwritten and asks before overwriting. The confirmation holds to what the preview showed: it sends the preview's overwrites, and the agent works out again what it would overwrite; when that differs, only the files the preview listed are overwritten, and any other existing file is skipped and listed. What is found again at a path when the files are written, such as a link or a directory that appeared since the question, is skipped and listed. An owner has one apply or preview in flight and at most 10 previews a minute (`429`). Re-applying is audited (`home.apply`).

**A seed that can't be written.** The agent downloads the archives once per apply and checks every one, reading every file in it, before it writes anything. A seed whose content can't be written, such as an archive that isn't one or is over its limits, never fails the server: the `home_seed` step succeeds with a detail that says the home was left without the seed and why, which the progress log shows, and the home counts as seeded. A seed that couldn't be read, such as the control server not answering, an archive whose download doesn't match its size and SHA-256, or the agent failing to read its own downloaded copy, fails the step, which is tried again.

**Writing them safely.** The agent writes the files as the user, in a process of its own binary running with the user's uid and gid and no other groups, so the kernel's permissions apply as to the user's own writes. Every write is confined to the home and follows no symbolic link: a path whose target or a parent directory is a link, or isn't a regular file or directory, is skipped and listed. A file is written to a new temporary file beside it and renamed over the old one, so a hard link to elsewhere is replaced rather than written through, and missing directories are made. The agent downloads archives into its state folder, checking each one's size and SHA-256, and removes them afterwards. The control server streams an archive a piece at a time, and an agent downloads at most 2 archives at once (`429 too_many_downloads`).

**Storage and limits.** Home files and uploaded archives are stored in the database, so seeding needs nothing outside it. An uploaded archive is limited to 50MB, and each user's archives to 200MB in total. Changes to them are audited (`home_file.create`, `home_file.update`, `home_file.delete`, `home_archive.create`, `home_archive.delete`) without their content, and a template's home files are in its `template.publish` entry with each content as its size and SHA-256.

#### 7.9.3 Home storage modes

| Mode              | How the home follows the user                                                                             |
| ----------------- | --------------------------------------------------------------------------------------------------------- |
| `block`           | A block volume per user per provider and region, attached to the server and mounted at the home path.     |
| `sync`            | Restored from S3-compatible object storage at start, pushed while running and at stop (§7.9.5).           |
| `network`         | Mounted from a network filesystem by the template's mount script (§7.9.6).                                |

A block volume can be attached to only one server at a time. Each template decides what a user's second concurrent server gets when the home is already attached elsewhere:

- `refuse` - the create fails with a message naming the server that holds the home (409 `volume_in_use`, with the server's name);
- `fresh` (the default) - an empty home for this server only, discarded at terminate. Creates always work; the progress log and the server page say the real home is on another server, naming it while it is live. A server being terminated still holds the home until its terminate finishes, so a create meanwhile gets a fresh home;
- `snapshot_copy` - a writable copy made from the home volume's latest snapshot, deleted when the server is terminated and never written back; the progress log and the server page say changes to it aren't kept. With no snapshot of the home yet, the server gets a fresh, empty home, as `fresh` gives, and the progress log and the server page say why, so creates keep working. It needs `block` or `sync` home mode (template validation refuses it with `network`), and a block copy is at least the home's size (§7.29). In `sync` mode it applies to a server that restores while another holds the write lease (a reader): it restores the home's latest available snapshot instead of the live home, as a writable copy that is never pushed and is discarded at terminate. With no snapshot of the home yet it restores the live home read-only, as any reader does, and the progress log and the server page say why (§7.9.5);
- `require_network` - the template must use `network` mode for concurrent use (template validation refuses `block` with this setting).

**Block volumes.** A create makes or reuses the user's home volume and the server name's data volume in its transaction, and the create job makes the new ones through the provider (`volume-create`, labelled with the installation and the volume) before it creates the instance. The create request names each volume with its id, kind, size and mount path, and a fresh home as scratch space without an id; the provider mounts them when it makes the instance. The agent's `mounts` step, first in every bootstrap run including a start's, checks each path is a mount point, so nothing lands on the instance's own disk by mistake, and gives its root to the user's UID and GID (a home mode 0700, a data volume 0755). A provider that answers `volume-create` unsupported makes servers without volumes; the progress log says so, and later creates on it don't ask again for a day, across restarts. Until a provider has answered, a create on it plans volumes and the storage quota counts them, so a user whose quota is below one server's volumes is refused on a provider that has none until any create there teaches it, or an admin raises the quota. Terminate and a failed server's cleanup detach the volumes (`volume-detach`, skipped where the provider can't) and keep them; a failed server holds its volumes until its cleanup has run. A volume the provider made nothing for is dropped then: one it was never asked to make (the create failed first), or one whose `volume-create` the provider answered with a failure, such as its own quota. One whose `volume-create` timed out, was cancelled or answered unreadably, with no later answer, is kept as `lost`, with its provider state, since the provider may have made it: it doesn't count toward storage, isn't used again (the next create makes a new one), and the volumes list shows it with an error, for expiry, deletion and offboarding (§7.29) to clean up. Each volume's creation, attachment, detachment and growth is audited (`volume.create`, `volume.attach`, `volume.detach`, `volume.resize`); deleting volumes and their expiry are in §7.29.

> **⚖ Trade-off.** In `block` mode a user's home is in one provider and region, and a second server cannot share it live. We accept this because block volumes are the fastest and simplest home on every cloud. Templates that need a home everywhere at once use `sync` or `network` mode.

On a shared server (§7.17), each user who connects gets their own home mounted, where the storage mode allows it.

#### 7.9.4 Data volumes

- A data volume belongs to the server name. Recreating a server with the same name in the same provider and region reattaches it.
- It mounts at the template's mount path, default `/workspace`. A repo given at create is cloned into `/workspace/<repo>`.
- It can be detached and attached to another of the owner's servers in the same provider and region.
- The template sets a default size (default 50G). Users can choose a larger size at create (at most 16T) and grow it later; size counts toward their storage quota (§7.21). The size given at create applies to a new data volume only; one that is reattached keeps its size.
- A create whose data volume is attached to another of the owner's servers, or is being attached, detached or grown, is refused (409 `volume_in_use`).
- Attaching, detaching and growing (§13.3) take a data volume only, and attaching and detaching a stopped server only; the target of an attach must have no data volume. Each is a provider call made while the request waits, and a provider that can't (`volume-attach`, `volume-detach` or `volume-resize` unsupported, as Docker, which mounts volumes only when it makes a container) answers 409 `unsupported`. While the call runs the change holds what it changes: an attach holds its server, so no other attach or create takes it, and a grow counts its new size against the storage quota until the provider answers. A terminate during a change waits for the provider's call and then releases the volume. A change the control server's restart interrupted is put back without asking the provider, with an error: a grow keeps its old size and a detach the attachment, to be tried again, and an attach keeps the volume attached to its server, since the provider may have attached it, with an error saying to detach and attach it again if the server doesn't mount it. A token limited to servers (§13.1) sees and changes only the data volumes attached to its servers, and can't attach one.
- Cloning and seeding are in §7.29.

#### 7.9.5 Sync mode

- **Restore** at start from the user's home prefix in the configured object storage (`storage.object_storage`: an S3-compatible endpoint, bucket, region, prefix and keys). A sync home template can't make servers while object storage isn't configured (`400`, field `template`). The restore is the `sync_restore` bootstrap step, after `account`, in every run including a start's.
- **Push** every 15 minutes while running (templates can change the interval, `sync.push_interval`; the agent pushes at most once a minute) and at stop or terminate.
- **Write lease.** One server holds the home's write lease; it pushes. Other concurrent servers get read-only restores and do not push. The lease passes on when the holder stops or terminates.
- **Excludes.** The template sets default exclude patterns (for example `~/.cache` and `node_modules`), and users can add their own. Excludes apply to sync pushes and to snapshots of the home (§7.29): a scheduled snapshot uses the scheduling template's `home.excludes` and the user's own; one on demand, or taken before a restore, those of the template of the server that last pushed the home (as of the version it was created with) and the user's own, or the user's alone when that server is gone.
- **Snapshot copies.** Under `snapshot_copy` (§7.9.3), a reader's presigns are of the home's latest available snapshot when its restore begins, chosen as it takes its role, instead of the live home: its manifest stands for the home's, and its blobs and their listing are the snapshot pool's. It never writes, as it doesn't hold the lease. The server's page and `GET /api/vms/{id}` (`sync.copy`, `sync.copy_of`) say which snapshot it restored, or that it restored the live home read-only as there is no snapshot yet. A snapshot a starting server restores from can't be deleted or pruned until it is running.

**Format.** A home is stored content-addressed under `<prefix>/homes/<user id>/`: a `manifest.json` listing each directory, file (mode, size, modification time and SHA-256) and symbolic link, and a `blobs/<sha256>` object per distinct file content. A push uploads only the blobs object storage doesn't hold, then the new manifest, then deletes the blobs neither the new nor the previous manifest names. A restore writes the entries that differ from the home (directories stay writable by the owner until their files are in, then get their modes, deepest first, so read-only ones such as Go's module cache restore) and deletes only the paths the server's last restore or push put there (kept in `~/.tidepool-sync-state`, which is never pushed), so files the image or a setup script made stay. Ownership comes from the account: the agent runs each restore and push in a worker process of its own binary started as the home's owner, so nothing in the home can make it read or write as root. A file over 5 GiB, or one that changed while it was read, is left out of the push with a warning, and its previous version stays. A home with no manifest is new: nothing was ever pushed (§7.9.2.1).

**Credentials.** Agents never hold the object storage keys. The agent asks the control server for presigned URLs (`POST /agent/sync/presign`, with its certificate), and the control server signs each request (AWS Signature Version 4, path-style, valid 5 minutes) after checking it: keys only under the owner's prefix and of the shapes above, a listing only of the blobs, at most 200 operations a call, rate-limited per server like the agent's other routes, with presigns of listing pages only under a lighter limit of their own; the agent waits and retries a `429`. PUT and DELETE need the write lease and a finished restore; a reader's presign answers `409 not_lease_holder`. Each PUT's URL signs the length the agent declared, and a blob's also signs its SHA-256 (`x-amz-checksum-sha256`), so object storage refuses any other body; no other `x-amz-` header is signed, and S3 refuses unsigned ones.

**Limits.** Each key a PUT URL is presigned for is recorded, one record per key with the largest length signed for it, whoever holds the lease, and reports never clear them: a record stops counting only once a measurement of the home (see State) that began after it was presigned finds its blob, or began after its URLs expired (the manifest's record counts until its URLs expire, as the old manifest is always found). A PUT carries the total size of the home the push stores (`home_bytes`), which must fit the template's `home.size`, and is checked again against the manifest actually stored when the push is reported (a push over it fails with a message). What object storage could hold of the home, its measured size plus the recorded PUTs, must fit twice `home.size`, which allows one push that replaces the whole home before its old blobs go. Its objects, measured plus recorded PUTs (the manifest aside, as it replaces itself), must fit 200,000; deletes always go on. The home's measured size plus the recorded PUTs, as the control server counts them and whatever `home_bytes` says, must fit the owner's storage quota. While URLs expired before a measurement accounted for them, PUTs wait (deletes go on) until the control server measures the home, within a minute. A batch past one is refused (`409 sync_limit`, with sizes rounded, or `409 quota_exceeded`).

**Lease.** The lease is taken with a conditional update as a server's restore begins (`POST /agent/sync/lease`, while it is provisioning or bootstrapping) when no live server holds it; a running reader isn't promoted, and takes the lease at its next start if it is free. The holder may write once its restore succeeded. The lease passes on only once the holder's instance is stopped or destroyed, after its final push, so a manifest write needs no condition of its own. The old holder's agent is gone by then, but URLs it was given and kept off the server can still overwrite the home until they expire, within 5 minutes; only the owner's own home is affected. A server its agent powered off while offline (§7.6.6) keeps the lease, unpushed, as a stop whose push failed does. A failed server's cleanup releases the lease without a push, except a holder with an instance and unpushed changes, or whose restore finished with no final push succeeding since: its instance is stopped, never destroyed, and it becomes stopped, keeping the lease, unpushed, with a message, so an admin decides (start it to push, or force a terminate). A holder with no instance recorded has nothing to push from: its cleanup destroys what is labelled for it and releases the lease. Taking, releasing and forcing the lease are audited (`home.lease_take`, `home.lease_release` and `home.lease_force`).

**Stop and terminate.** The control server asks the holder's agent to push over its tunnel before the provider stops or destroys the instance.

- A stop's push is tried with the stop job's retries. After the last, the server is marked unpushed before the provider stops it, so a stop that then fails keeps the changes too, and the stop goes on; the server keeps the lease until a later push succeeds: its next start pushes those changes instead of restoring. A push there that fails doesn't fail the start: it is reported, and the server comes up keeping the changes and the lease, and pushes again on its interval.
- A terminate keeps the holder's agent certificate until its push succeeds, then revokes it. A push that keeps failing is tried again for up to 15 minutes, then the terminate ends: the server goes back to the state it was terminated from, with a message on its page and in the API (`sync.attention`) saying nothing was lost, audited as `vm.terminate_stopped`. A failed server goes back to failed, keeping the lease unpushed, and its cleanup is queued again. A system terminate (idle, lifetime or quota) instead stops the server, which keeps the lease, unpushed, with the message, so breaking pushes can't hold off a terminate and nothing is lost.
- Terminating a stopped holder whose restore had finished (it has unpushed changes and no agent to push them) fails at once (`409 sync_unpushed`), saying to start it so it can push them, or to have an admin force the terminate. A system terminate skips it, with one warning on its page, and the timers go on to other servers; it is listed under "Held servers" on the "Needs attention" page (§14.6) and in its API (`held_servers`, §13.8), with the skipped terminate's reason and since when, so an admin starts it (it pushes) or forces the terminate. Tidepool never forces one on its own, as that could lose real work after an outage. An admin's forced terminate (`DELETE /api/vms/{id}?force=true`, `tidepool terminate --force`) drops the lease without a push, audited as `home.lease_force`, and loses what wasn't pushed.

**State.** The server's page and `GET /api/vms/{id}` (`sync`) show the server's role, the lease holder, the server's last restore and push, the home's last push and by which server, the home's size in object storage, and the last error, including files a push left out. The control server measures the home with its own listing of the prefix, counting at most 200,200 objects (a home past that is recorded at it, which refuses new objects but not deletes), one at a time for a home: after a push report from the holder, only when write URLs were presigned since its last measure and at most once a minute; after every final push that succeeded; and, every minute, for each home with URLs that expired before a measurement accounted for them, as their uploads may have happened without a report. That size, taken after the push deleted the blobs it no longer needs, counts toward the owner's storage quota (§7.21.1). A push report from any other server is refused (`409 not_lease_holder`) before anything is listed.

**User excludes.** Users set their own patterns on the Account page or with `PATCH /api/me` (`home_excludes`), added to the template's `home.excludes`. A pattern with a `/` inside or starting `~/` is matched from the home; one without matches any path segment; a trailing `/` matches only directories; `*`, `?` and `[...]` match within a segment. A pattern may not be absolute, contain `..`, `**` or a leading `!`, or name or match the whole home (`~/`, `*`, `*/*`); at most 100 patterns of at most 256 bytes each, for the template's and the user's.

#### 7.9.6 Network mode

The template supplies a mount script and an unmount script, in `home_network.mount_script` (required for `network` mode) and `home_network.unmount_script`, each UTF-8 text of at most 64 KiB, stored with LF line endings and shown in logs and the audit log only as their size and SHA-256, as the setup script is (§7.20.2). Template validation refuses either script with another home mode. The agent runs them as root through `sh`, from a file in its state folder (mode `0700`, removed afterwards), with the user's login (`TIDEPOOL_USER`), UID (`TIDEPOOL_UID`), GID (`TIDEPOOL_GID`), the home path (`TIDEPOOL_HOME`, `/home/<login>`), the server id (`TIDEPOOL_SERVER_ID`), `TIDEPOOL_HOME_NEW` and `TIDEPOOL_HOME_CREDENTIALS` in the environment. `home_network.credentials` names the per-user credentials the scripts need (§7.9.6.1), at most 8, each matching `^[a-z][a-z0-9_]{0,31}$`; before each script the agent writes the owner's values to a folder in its state folder, owned by root with mode `0700`, one file per name with mode `0600`, which `TIDEPOOL_HOME_CREDENTIALS` names, and removes it after the script, and on unmount. The repository ships NFS and JuiceFS examples (`examples/storage/nfs`, NFS with `sec=krb5p` and a Kerberos keytab per user, and `examples/storage/juicefs`, a JuiceFS volume per user, with shellcheck and bats tests). Each mounts only the user's own export or volume at the home, refuses a home that is a link before it mounts, checks the mounted home is a folder of its own at the home's path, gives it to the user while its `.tidepool-home` marker is missing, writing the marker last so a run that failed part way is taken up again, refuses a marked home another uid owns, and unmounts the home on any failure after the mount, so neither the next attempt nor a temporary home takes a home it refused.

- **Mount.** The bootstrap's `network_mount` step (§7.4.1), after the setup script and before the account, runs the mount script at every boot, a start's included, with the step's retries and its 2 minutes an attempt, its output in the progress log. A home that is a mount point already is left as it is; an attempt that fails, as a script killed by its time limit, and leaves a mount that wasn't there before the step's first attempt has it unmounted, and logged, before the next attempt or the temporary home, so neither takes a mount the script never checked; after the script the agent checks the home is a mount point, so nothing the user writes lands on the server's own disk by mistake, and fails the attempt otherwise. The mount script creates the file `TIDEPOOL_HOME_NEW` names when the home it mounted is new, as when it made the user's folder, which home seeding (§7.9.2.1) reads. A credential the template names that the owner hasn't set fails the step at once, without retries, saying which names an admin must set on the user's page, or gives a temporary home under `unreachable: local`.
- **Unreachable.** `home_network.unreachable` (`fail` by default, or `local`) decides what happens when the mount script fails its last attempt. `fail` fails the step, and the server becomes `failed`. `local` gives the server a temporary home on its own disk instead, the home folder owned by the user with mode `0700`, and the step succeeds saying so; a temporary home counts as new when its folder was missing or empty, as the mount point the failed attempts made. The progress log says it, the server page shows a warning at the top and in its storage card, every new session gets a `tidepool:` line saying so (the gateway's, on their stderr, and direct sessions, through the agent), and the sessions open when it happens are told too. What the user saves in it isn't in the network home; the next start tries the network home again, and once it mounts, the warning goes and the progress log says the temporary home's files stay under the mount on the server's disk until it is terminated. When `local` finds the home a mount point after all, as when an earlier attempt's mount took effect late, the home is the network home.
- **Remount.** A server that restarts outside Tidepool, as a reboot from inside it, has its tunnel open again with no run. The agent records the boot's id, the kernel's boot id (`/proc/sys/kernel/random/boot_id`) with PID 1's start time (the 22nd field of `/proc/1/stat`, so a container or a machine sharing its kernel that restarts counts as a new boot), in its state folder with each mount, temporary home or remount attempt. At the first tunnel open of a new boot, when the plan names a network home that isn't a mount point, it runs the mount script once, with the credentials, within 2 minutes, and under `local` falls back to a temporary home. A tunnel that opens again in the same boot, as after a network blip, a control server restart or an agent upgrade, mounts nothing, a boot id that can't be read counts as the same boot and is logged, and a temporary home is never mounted over outside a start, since the user's files are in it. The agent reports what it got in a `home` message on the control stream (§7.6.2): `network`, `local` or `unmounted`, with a detail of the script's output. The control server takes one `home` message per tunnel open and drops the rest, as it does one from a tunnel that closed or that a newer one replaced; on a running server with a network home it records a home that changed, with a line in the progress log, at most 10 lines between two bootstrap runs though the home is always recorded, and says a home that changed to `local` or `unmounted` in its sessions as a temporary home is. An `unmounted` home (under `fail`) has a warning at the top of the server page and in its storage card, and every new session's `tidepool:` line says the home isn't mounted, so files saved there land on the server's disk; a stop and start runs the step again, as does the next reboot. The plan carries the server's home mode, so an agent that restarted still tells its direct sessions.
- **Unmount.** The stop and terminate jobs ask the agent, through an `unmount` stream (§7.6.2), to run the unmount script before the provider stops or destroys the instance, when the home is a mount point and the template has an unmount script. The ask carries the owner's account, the network home's settings and the owner's credentials (§7.6.2), as an agent that restarted since its plan has none of them, and the agent removes the credentials once the script has run. The ask waits at most 2 minutes and never holds the stop or terminate: an agent that isn't connected (as on a stopped server), a script that fails, and one that runs out of time are only logged in the progress log, and the job goes on. A terminate's agent keeps its certificate for the unmount (§7.4.5).
- **Sharing.** Every server of the user mounts the same home, so concurrent servers share it live; `require_network` is valid with `network` mode, and `snapshot_copy` isn't (§7.9.3).
- **Storage.** A network home isn't a Tidepool volume: no volume is made or attached for it, it doesn't count toward the storage quota (§7.21.1), it isn't snapshotted, and deleting a user doesn't delete it. A provider without volumes keeps the network home. Size, quotas and backups are the filesystem's to manage.

Performance is best effort. The documentation says heavy builds belong on the data volume.

##### 7.9.6.1 Home credentials

A network home reached with one credential for every user, such as an NFS export mounted with `sec=sys` and `no_root_squash` or one JuiceFS volume for everyone, gives root on any server access to every user's home, and every user has root on their own servers (§7.9.2). So the scripts use credentials of each user's own, which a template names in `home_network.credentials` and admins set per user.

- **Setting them.** Admins set and unset a user's values on the user's admin page, with `PUT /api/users/{id}/home-credentials/{name}` (`{"value"}`, base64) and `DELETE` (§13.7), or with `tidepool home-credentials set <user> <name> --file <path>` (`-` for stdin) and `tidepool home-credentials remove <user> <name>`. A value is bytes, as a keytab is, at most 64 KiB; the page takes text, or base64 for binary values. A user's values of the credentials one template names hold at most 256 KiB together, so the largest plan, sent without escaping `<`, `>` and `&`, fits the agent's 1 MiB: a value that would go over is refused when it is set, a template whose credentials some user's values already put over is refused when it is saved, and a plan whose values are over anyway, as for a declared template, carries none, which fails the mount as missing ones do. Values are never shown again: the page, `GET /api/users/{id}/home-credentials` and `tidepool home-credentials list` name each credential the user's templates name and each one set, whether it is set, when and by whom, and which templates name it.
- **Storage.** Values are sealed with the provider env key (§7.25.1), with the user's id and the name as associated data, in `home_credentials` (§10.1); a database that holds any won't start without the key. Setting and unsetting are audited (`home_credential.set` and `home_credential.unset`) with the name only, and values are never in logs, events or the developer summary.
- **Delivery.** The values go only into the plan of a server the user owns, once it is claimed, and the unmount request (§7.6.2); never to an unclaimed pool server. A value that can't be opened is left out and logged by name, which fails the step as a missing one does. A plan whose values can't be read isn't sent; the agent asks again.
- **On the agent.** The agent writes them before each script and removes them after it, and when it unmounts (§7.9.6). A name that isn't valid is refused.
- **Offboarding.** A user's credentials go with the user's row; user deletion and offboarding (#61) delete them.

**OrbStack.** OrbStack has no attachable volume API, so its templates use `sync` or `network` mode, on isolated machines by default. A template can opt into non-isolated machines with host-directory homes and data, where the OrbStack script maps them to directories on the Mac. The template editor warns that a non-isolated machine can read the Mac's whole filesystem at `/mnt/mac`.

### 7.10 Networking

Each template sets:

- **Network mode.** `private`: no ingress ports are open, though the server may still have a public IP for outbound traffic. `public`: ingress allowed per the provider's firewall settings in the template.
- **Direct access.** Whether direct SSH and mosh to the server are allowed (§7.12, §7.13.4). Direct access needs ingress, so it implies `public` for those ports.
- **Reachability.** How the gateway reaches the server: `tunnel` (the agent's outbound tunnel, §7.6.2) or `private_network` (a VPC or WireGuard network shared with the control server, where the gateway connects to the server's private address). For Docker servers on the control server's own host, `private_network` is a Docker network shared with the Tidepool container (§7.3.5). Registered agentless hosts have no template: the gateway connects to their address directly, or through a relay agent's tunnel when the host or its profile names a relay selector (§7.35.12).

### 7.11 SSH gateway

#### 7.11.1 Server

The gateway is an SSH server built into Tidepool (`golang.org/x/crypto/ssh`), listening on a configurable port (default 22, §15.3). It has its own host key (`gateway-host.key`, Ed25519), generated at first start and kept under `/data/keys` like the CAs (§9): its fingerprint is recorded in `pki_keys`, and the server refuses to start when the file is missing or holds another key, since every user's `known_hosts` names it.

Everything a connection does is bounded. The gateway holds at most 4096 connections, of which at most 256 may still be authenticating, 10 from one address (an IPv6 address counted by its /64), 32 from one network (an IPv4 /24 or an IPv6 /48) and 64 from one IPv6 /32; a connection over a limit is closed at once. Once 128 connections are authenticating, new ones are dropped at random, with a chance rising evenly from none at 128 to every one at 256, as OpenSSH's `MaxStartups` does, so stalled clients can't keep everyone else out. The key exchange must finish within 20 seconds of connecting, and authentication within 120 seconds after it (OpenSSH's `LoginGraceTime`), which leaves time for a user's first answer at their client's host key prompt; a connection that comes in while at least 128 others are authenticating gets 20 seconds for all of it instead. At most 6 authentication attempts are allowed. Failures are counted by sign-in's rules (§7.26.1), with a key's fingerprint in the place of a username: a key that fails to authenticate 5 times from one address waits 1 minute there, doubling with each further 5 up to 15 minutes; an address with 30 failures in 15 minutes waits 15 minutes, counting each connection that ended without authenticating after a key failed once, however many keys it tried, and each connection that ran out of time without offering a key, before or after the key exchange, which costs a client nothing; and an IPv6 network (a /48) with 100 such timeouts in 15 minutes waits 15 minutes, so a client can't rotate through its network's addresses. IPv4 networks aren't held back for timeouts, since a /24 is often shared (a carrier's NAT pool, a cloud range); their addresses count one by one, and the 32-per-/24 cap on authenticating connections applies. A client that leaves in time after the key exchange without failing a key, such as one whose user said no at the host key prompt or `ssh-keyscan`, isn't counted, nor is one that tried other keys and then authenticated, so users behind one address don't lock each other out; a successful login clears nothing. A user has at most 20 connections open at once; a connection has at most 10 sessions, and a user at most 40 over all their connections, which bounds the memory one user's sessions hold. The per-user session limit of §7.11.6 comes on top. Opening the hop to the server, dialing and its sshd's handshake, must finish within 30 seconds. A connection that closes meanwhile, because its client left, its user was disabled or the gateway is stopping, gives up its hop at once and stops counting against the per-user and global connection limits as soon as it closes, so a user who reconnects right away isn't refused for connections that are already gone.

#### 7.11.2 Addressing

| Form                               | Meaning                                                                                  |
| ---------------------------------- | ---------------------------------------------------------------------------------------- |
| `ssh brave-otter@gateway`          | Connect to the caller's server `brave-otter`. The user is identified by their key.       |
| `ssh jose+brave-otter@gateway`     | Connect as login user `jose` to server `brave-otter`, for shared servers (§7.17) or users with more than one Tidepool account on one key. |
| `ssh -J gateway brave-otter`       | ProxyJump, through a connection nested in the gateway connection (below). `tidepool ssh-config` prints, or writes, `Host` entries for every server the user can reach. |
| `ssh gateway`                      | No server named: an interactive menu lists the user's servers (and shared ones) with state, and offers Connect, Start and Create. |

The server name in these forms resolves first among the caller's own servers, then among servers shared with them where the name is unambiguous; `owner/name` in the menu and `owner+name` style routing break ties.

Until sharing (§7.17) and registered hosts (§7.35) arrive, an address reaches only the caller's own servers that aren't terminated, admins included: it is a server's name or its id (a name is never shaped like an id, §7.1.2), alone or after the caller's username or login and a `+` (`jose+brave-otter`); another user's name before the `+`, or an id of another user's server, is refused as no server. A name that is the caller's username or login, or nothing, opens the menu unless the caller has a server of that name, since `ssh gateway` sends the local user name; another name that isn't a server of the caller's follows `connect.on_missing` (§7.1.3). A running server is reached at once; a stopped or missing one follows §7.1.3.

The menu needs a PTY; without one the connection is refused with how to name a server. It lists the caller's newest 100 servers, numbered, with their states (in their colors on a terminal that isn't `dumb`) and templates, and reads one line at a time, so it works in any terminal: a number or a server's name connects (a stopped server is started; picking it is the confirmation `prompt` asks for, while `refuse` names the start command), `n` creates a server by `connect.on_missing` (`prompt` asks for a name, empty for a generated one, then the template and region; `create` asks only for the template when there are several; `refuse` names the create command), and `q` quits. An answer is printable ASCII of at most 64 bytes with backspace and Ctrl-U, arrow keys and other escape sequences are ignored, Ctrl-C or Ctrl-D quits, 10 answers that aren't a choice close the menu, and 5 minutes without a keystroke the answer takes closes it. The menu and the questions run on the client's first session once it asks for a shell, a command or a subsystem, which must come within 10 seconds; that session's PTY, environment (at most 64 variables and 16 KiB) and last window size are then sent to the server, and what the user typed after their last answer reaches the server's shell. The gateway accepts the PTY and environment itself, so a terminal the server then refuses is told on stderr and the session goes on without one. While the flow runs, other sessions the client opens wait for the server, at most 4 of them. Progress lines and errors from servers are shown with control and format characters replaced. A username that holds a `+` is matched whole before anything after a `+` is read as a server.

**ProxyJump.** `ssh -J gateway brave-otter` opens a `direct-tcpip` channel to `brave-otter:22` on its connection to the gateway. Where ProxyJump and port forwarding (§7.11.4) split is the channel's destination: a `direct-tcpip` channel to port 22 of a host that is the name or id of one of the caller's own servers that aren't terminated is a ProxyJump, and every other channel is a port forward. A ProxyJump is a gateway connection, not a port forward, so it needs no `port_forwarding` and follows the SSH access rules instead. The gateway runs an SSH server of its own inside the channel, with the gateway's host key, and the nested connection must authenticate with the same key as the connection it came through; no other key is asked to sign, certificates aren't accepted, and a nested connection that fails is audited as `gateway.refuse` with `jump_key_mismatch`. The nested connection is then served as any other: its target is the server the channel names, whatever SSH user name it sends; it counts against the caller's connection caps (from when its channel opens) and session limits; it is closed with the connection it came through, by disabling the user or deleting the key; and it is routed, connected (a stopped server follows `connect.on_stopped`, §7.1.3), audited, recorded and limited as a direct connection to that server is, its audit entries carrying `"via": "proxy_jump"`. A ProxyJump never creates a server. A destination that names another user's server, a terminated server or no server at all is not a ProxyJump: it is a port forward like any other, which on a connection routed to a running server waits for the hop, and on a connection that can't hop (a refused route, the menu or another connect flow) is refused as naming no server (audited as `gateway.refuse` with `no_server`); one queued on a connection whose hop failed is refused with why the hop failed. Another port of a server, or a Unix socket, is a port forward too. ssh sends the local user name to the gateway, and the entries `tidepool ssh-config` writes send the caller's username, which opens the menu, names nothing, or names a server of the caller's of that name: a connection whose client opens a ProxyJump before its first session, when its route is the menu or another connect flow, or before any other channel, when its route is refused or is a server named for the caller's username, carries ProxyJumps only, refusing its own channels and requests, and its route is neither run nor audited. A connection routed by the caller's username to a server waits up to 10 seconds for its client's first channel or remote forward before it opens its hop, so a ProxyJump makes no hop there; a connection whose own route is refused, or whose hop fails, after it opened a ProxyJump stays open for its ProxyJumps. A connection routed to a server carries ProxyJumps beside its own sessions. A nested connection keeps its slot until its channel is fully closed; a client that doesn't answer the channel's close within 10 seconds has the connection it came through closed.

`tidepool ssh-config` prints a `Host` entry for each of the caller's servers that aren't terminated: `HostName` the server's name, `User` the caller's username, `Port` 22, `ProxyJump` the caller at the gateway (`gateway.advertise_addr` when it is set, else the host of `server.public_url` and the port the gateway listens on, from `GET /api/gateway`, §13.2) and `HostKeyAlias` the gateway as `known_hosts` names it, since the nested connection presents the gateway's host key, so the client's entry for the gateway verifies every server. `--write` writes the entries to `~/.ssh/tidepool.config` (or `--file`), replacing it, for an `Include` in `~/.ssh/config`; `--json` prints them as JSON, after writing them with `--write`. Since the entries go into the user's ssh_config as they are, the gateway's host must be a hostname or an IP address, wherever it comes from, and `tidepool ssh-config` refuses any value that is empty or holds whitespace or a control character.

Registered hosts (§7.35) are addressed the same way: `ssh deploy+db-1@gateway` connects to host `db-1` as login `deploy`, and `ssh db-1@gateway` uses the user's only granted login there (or asks, when there are several). Host names are unique across the installation and resolve after the caller's own and shared servers. For a host, the certificate's principal is the granted login (§7.35.3). The interactive menu lists the hosts the user has grants on, and offers to request access to the others they can see.

#### 7.11.3 Authentication

Users authenticate with SSH public keys they have uploaded (§7.26.2); the key a client proves it holds names the user. Certificates and other methods aren't accepted. The gateway asks for a signature from any key a client offers, registered or not, so its answers don't tell which keys are registered. So a registered key must be among the first 6 keys the client offers, and each key it offers before that may ask the user for something (a FIDO touch, an `ssh-add -c` confirmation, a passphrase); users with several keys should set `IdentitiesOnly yes` and `IdentityFile` for the gateway's host in their SSH configuration. A disabled user, or a key no one registered, gets SSH's plain authentication failure. A user who already has the most connections open is told so in an authentication banner (`tidepool: <reason>`) and the connection ends. An account the auth proxy made is refused once it hasn't signed in through the proxy within `auth.proxy.token_sign_in_window`, as its API tokens are (§7.26.3); the window is checked when a connection opens, not while it lasts. Disabling a user, or unlinking their account from its proxy identity, closes their gateway connections at once, and deleting a key closes the connections it opened.

The gateway then connects to the server's sshd as the user's login there, with a certificate signed by Tidepool's internal SSH CA:

- **Login.** The user's account on servers (§7.9.2) is their username when it matches `^[a-z_][a-z0-9_-]{0,31}$`, isn't a reserved system name and doesn't have the form `u<digits>` (another user's fallback), and `u<uid>` otherwise.
- **Principal.** `tidepool:<server id>:<login>`. The agent writes each account's `/etc/ssh/tidepool_principals/<login>` with that one line, and sshd trusts the CA with `TrustedUserCAKeys` and `AuthorizedPrincipalsFile /etc/ssh/tidepool_principals/%u`, so a certificate is good for one account on one server. The bootstrap's `sshd` step (§7.4.1) writes the CA's keys to `/etc/ssh/tidepool_user_ca.pub`, one per line (the active key, and during a rotation the next or retiring one, which the agent keeps current each time its tunnel opens, §8.7.4), and the two settings, with `PasswordAuthentication no` and `KbdInteractiveAuthentication no`, since users reach a server with certificates, `AuthorizedKeysFile /etc/ssh/tidepool_authorized_keys/%u` and `AuthorizedKeysCommand none`, so keys log in only through the files the agent writes for direct access (§7.12), `ExposeAuthInfo yes`, so the session recorder can read which key a direct login used, and `PermitUserEnvironment no`, in `/etc/ssh/sshd_config.d/10-tidepool.conf` when `sshd_config` includes that folder and at the top of `sshd_config` otherwise, checks a candidate `sshd_config` with the settings at its top with `sshd -t -f` before putting any of them in place, after making host keys with `ssh-keygen -A` when the image has none, and reloads sshd through systemd or with a SIGHUP to the sshd its pid file names, failing when that sshd can't be signalled. Without `/etc/ssh/sshd_config`, as on openSUSE, whose sshd then reads `/usr/etc/ssh/sshd_config`, the settings go with that file: only the drop-in when it includes the folder, and otherwise an `/etc/ssh/sshd_config` of the settings and its contents (just the settings when there is neither). `sshd_config` and the drop-in keep their modes. An operator's `sshd_config` that sets `PasswordAuthentication`, `AuthorizedKeysFile` or `AuthorizedKeysCommand` before its `Include`, or inside a `Match`, can override the drop-in, and so can options on sshd's command line; Tidepool doesn't check for either, and direct logins are then only as recorded as that configuration lets them be. Since `AuthorizedKeysFile` names only Tidepool's files, even when the template allows no direct access, keys in a user's `~/.ssh/authorized_keys` never log in to a Tidepool server, including keys a provider or an image put there. Registered hosts (§7.35) may decide password logins differently.
- **Key.** A new Ed25519 key made for each gateway connection and held only in memory; the user's own key never reaches the server, so users' keys are written to a server only when its template allows direct SSH (§7.12).
- **Validity.** From 1 minute before it is signed, for servers whose clocks are a little behind, to 1 hour after, with a random serial and the key id `tidepool:<username>:vm:<server id>` for sshd's logs.
- **Extensions and options.** `permit-pty`, plus `permit-port-forwarding` and `permit-agent-forwarding` only for a user who may forward ports or their agent (§7.11.4); no X11 forwarding and no `~/.ssh/rc`, since the gateway proxies sessions itself. The critical option `source-address=127.0.0.1/32,::1/128` holds the certificate to the agent's tunnel, which reaches sshd on the server's loopback; servers reached over `private_network` (§7.10) widen it to the gateway's address there.

A connection that authenticated but can't be served (no server by that name, a server that isn't running, an agent that isn't connected, a hop that failed) is refused with one line on the session's stderr, `tidepool: <reason>`, and exit status 1, once the client asks for a shell, a command or a subsystem; another kind of channel is refused with the reason. The gateway then waits for the client to close the connection, or closes it after 10 seconds. Connections are audited as `gateway.connect` (with `connect`: `start`, `create`, `wait` or `menu` when connecting did more than reach a running server), refusals as `gateway.refuse` and failed authentications as `gateway.auth_failure`; a connection that closes after authenticating and before its hop opens is audited once, as `gateway.refuse` with `connection_closed`. Entries name the user, the server, the login, the server name asked for (its first 128 bytes), the key's fingerprint and the certificate's serial, never a key or a certificate. At most 10 refusals a minute are audited for one user; the rest are logged.

The gateway also verifies the machine it connects to: it checks the SSH host key every server and registered host presents against the keys Tidepool has pinned for it, and refuses a key that doesn't match (§7.11.7).

#### 7.11.4 Channels

- **Shell and exec** sessions are proxied and recorded per the template's policy (§7.15).
- **scp, sftp and rsync** are proxied and kept as metadata only: the sftp subsystem or the command line, the byte counts and the exit status, never their contents, and with no recording whatever the policy. A session is a file transfer only when it has no terminal and asks for the sftp subsystem, or runs a command shaped exactly as OpenSSH's clients send it: `scp` with only `-t` or `-f`, any of `-r`, `-p`, `-d` and `-v`, `--` and one path, or `rsync --server` with only options, `.` and its paths. A command line with shell metacharacters (`;`, `|`, `&`, `$`, backtick, parentheses, `<`, `>`, a backslash or a line break) is never one; everything else is recorded under the policy. When the policy records sessions, the gateway also checks that a transfer speaks its protocol: the first bytes each way must be scp's (the zero byte that acknowledges, a `C`, `D`, `T` or `E` line, or an error), sftp's (an `SSH_FXP_INIT` from the client and an `SSH_FXP_VERSION` from the server, with a sane length and a version up to 6) or rsync's (each side's protocol version). It holds the server's output until it decides, at most 4KiB each way and 10 seconds; a transfer that doesn't speak its protocol, or is still undecided then, is recorded under the policy from its start, with what it held. A transfer that ends undecided is recorded from its start, with what it held, when the server sent anything on stdout other than its protocol, or sent nothing on stdout and anything on stderr, so a command that isn't there (`scp: command not found`) is recorded too. The check reads the server's stdout only, so what a noisy login script writes on stderr doesn't make a real transfer recorded, though stderr is recorded with the rest when the transfer is. Once the check has decided, stderr isn't checked at all: a real transfer's stderr isn't recorded, whatever it holds. The user's first bytes count even when the client sends them before the gateway has passed its request on, as OpenSSH's clients do; at most 64KiB of them are kept for the check, far more than any real client sends before its request is answered, and past that the file list is marked incomplete.
- **Transfer files.** scp (the legacy protocol, `scp -t` and `scp -f`) and sftp sessions, scp over sftp included, list every file they move, or try to, as session metadata, never its contents: its path on the server (cut to 1KiB), its direction (`upload` or `download`), its size, the bytes of it that went through the gateway, and its outcome: `complete` when both sides agreed it was done, `partial` when the session or the client stopped first (an sftp read that never reached the end of the file is partial), `failed` with the message of the side that failed it, or `unknown` when the list stopped while it was being moved. For scp the size is the one the sender announced; for sftp it is the furthest offset read or written. sftp lists each file it opens, so a file it looks up and doesn't find, which it never opens, isn't listed. scp names the file and the gateway joins it to the command's path: under the folder of the path a download names, and under the target of an upload, except that an upload whose name is the target's last element is the target itself; when an upload copies a file or folder under a new name that isn't a folder on the server, the listed path is the target followed by the name the client sent, since only the server knows which it was. The gateway reads both protocols from the stream as it passes, with bounded memory, and never holds up or changes the transfer. It keeps at most 8KiB of an sftp packet and 4KiB of an scp line (a longer error line is cut), and tracks at most 1024 sftp requests in flight, 1024 open sftp files and scp folders 256 deep. Past one of those limits, as `sftp -R 2048` goes, it tracks no more of them and marks the list incomplete (a file opened past the limit is listed as `unknown`, and files in deeper scp folders under the deepest folder named), but it goes on checking that the stream speaks the protocol: each sftp packet's length and type, and each scp line and answer. An sftp length over 4MiB, longer than any implementation sends (OpenSSH's packets are at most 256KiB), is a stream that isn't SFTP, as text read as a length always is, and so are `SSH_FXP_INIT` and `SSH_FXP_VERSION` anywhere but first. A session lists its first 1000 files; it counts the rest and says "and N more files, not listed". The list is kept with the session when it ends, so a running transfer lists none yet, and one left open when the control server stopped is marked incomplete. When the stream stops speaking the protocol (a packet type or a line the protocol doesn't have, an answer nobody asked for, a zero length), the list is marked incomplete and the files being moved then are `unknown`; and when the template's policy records sessions, the session is recorded under it from that point, with a marker saying so (`the session stopped speaking the scp protocol, so it is recorded from here`) and a warning in the log, which catches a server whose root swaps scp or the sftp subsystem for a program that speaks the first message and then a shell. What came before that point isn't in the recording. rsync sessions are checked by their first message only, list no files, and stay as they are: metadata only once their first message checks out.
- **Port forwarding** (`-L`, `-R`) and **agent forwarding** (`-A`) are allowed or refused per permission set (§7.26.4): `port_forwarding` allows `direct-tcpip` channels (`-L`), `tcpip-forward` requests and the server's `forwarded-tcpip` channels for them (`-R`), and their Unix socket forms (`direct-streamlocal@openssh.com`, `streamlocal-forward@openssh.com`); `agent_forwarding` allows a session's `auth-agent-req@openssh.com` and the server's `auth-agent@openssh.com` channels. Admins have both. The permissions are read when a connection is routed, and the hop's certificate permits only what the user may do. A role, group or permission set change that takes `port_forwarding` or `agent_forwarding` away from a user closes their connections that had it, as disabling the user does, and their sessions end with `gateway_closed`; a connection being routed while such a change lands reads the permissions again. Web terminal connections (§7.14) never forward: their hop's certificate permits no forwarding, whatever the user may do. A forward the user may not make is refused with a message naming the permission and audited as `gateway.refuse` with `forwarding_not_allowed`, within the user's refusal budget (§7.11.3). Forwards asked for while the menu or a wait runs are refused, except that remote forward requests (up to 16) wait for the hop and are then sent on, as `-R` asks right after authenticating; a refused connection answers them false. Global requests that come while they wait (keepalives, forwards past 16) are answered false in their turn after them, since the client matches answers to its requests in order. A forwarded or agent channel the server opens before the user asked for one, or after the server refused the forward or the remote forward was canceled, is refused. Each forwarded channel is kept as metadata only: a session (§10.1) of kind `forward` (ports and Unix sockets) or `agent`, with its channel type and address (`direct-tcpip localhost:5432`, `forwarded-tcpip 0.0.0.0:8080`) as its command and the bytes each way, with no recording, audit entry or activity line, since a browser over a port forward opens hundreds. Forwarded channels don't count toward the session limits of §7.11.6 or the channel caps of §7.11.1; a connection has at most 64 open at once. Each ends at its target's max session duration from when it opened; the idle-session disconnect doesn't apply. A `direct-tcpip` channel to port 22 of one of the caller's servers is a ProxyJump, not a port forward, and follows §7.11.2 instead.
- **X11 forwarding** is always refused, and so are session requests and channel types the gateway doesn't proxy. Channels and requests a server opens toward the user, other than a session's exit status or signal, its `eow@openssh.com` (end of writes) and its keepalives, are refused too.

#### 7.11.5 IDEs

IDEs that connect over SSH (VS Code Remote-SSH, JetBrains Gateway) work through ProxyJump with the ssh_config `tidepool ssh-config` generates (§7.11.2). Their connections are sessions like any other and count as activity. There is no IDE-specific support in v1.

#### 7.11.6 Session limits

- At most 20 concurrent sessions per user, across all servers (global default, `defaults.sessions.max_per_user`). Every session counts, whatever server, connection or path it takes: gateway sessions, web terminal sessions (which go through the gateway's session handling), and mosh sessions (§7.13.3); a new session is refused when the user's open sessions reach the `max_per_user` of the template of the server it is for. The gateway refuses it as it opens, with `you have 20 sessions open through Tidepool, and at most 20 are allowed; close one and try again` (the count can be past the limit, when the other sessions are to servers whose templates allow more), or with that line on stderr and exit status 1 for a session that ran the menu or a wait, and audits it as `gateway.refuse` with `too_many_sessions`, within the user's refusal budget (§7.11.3). A session whose server's limits can't be read is refused and audited the same way, with `hop_failed`.
- A session ends after the template's max session duration (default 24 hours), counted from when its channel opened, file transfers included, and the menu and the wait for the server too. It is warned on its stderr at the template's `warnings` times before the end (default 15 minutes and 1 minute), with `tidepool: this session ends in 15m; sessions to this server last at most 24h`; the warnings aren't recorded. At the end it gets `tidepool: this session reached 24h, ...` on stderr and exit status 1, and is closed with the end reason `max_duration`, even when the server isn't answering a request the user is waiting on (after 5 seconds at most).
- A template can set an idle-session disconnect: a session with a terminal the server granted that has no input from the user for that long is closed, with a line on stderr, exit status 1 and the end reason `idle_disconnect`, and no warning first. Sessions without a terminal (commands, file transfers) are never closed for being idle, since they often read no input. Off by default. This is separate from the server's idle timer.
- The limits are read from the template version the server was made from when each session opens, as the recording policy is (§7.15).

#### 7.11.7 Host key checks

The gateway pins and verifies the SSH host key of every server and registered host it connects to, so a connection that reaches the wrong machine, or a machine whose sshd has been replaced, is refused before the gateway presents a certificate or a credential. A machine can have several pinned keys (one per algorithm, or old and new during a rotation); a presented key must equal one of them. Keys are Ed25519, ECDSA (P-256, P-384, P-521) or RSA, compared in constant time and shown by their SHA256 fingerprint in OpenSSH's form (`SHA256:...`). The check runs in the hop's key exchange, which offers the algorithms of the machine's pinned keys first and no host certificates, so a machine with several keys presents a pinned one; every way to a server (a direct connection, the menu, a wait for it to start or be made, a queued session) goes through the same hop, so none skips it.

- **Servers and agent-enrolled hosts.** The agent reports its sshd host keys over its authenticated tunnel (or its mTLS heartbeat in `private_network` mode) at bootstrap or enrollment, and Tidepool pins them. The report at bootstrap or enrollment replaces any keys pinned before. A later report that differs, for example after sshd's keys were regenerated, is accepted automatically and replaces the pinned keys, with an audit entry (`host_key.update`, naming the old and new fingerprints). The agent reads the public keys in `/etc/ssh/ssh_host_*_key.pub` and sends at most 16 of them, in `authorized_keys` form without comments, as a `host_keys` message (§7.6.2): when its tunnel opens, right after the bootstrap's `sshd` step, which may have made them, so the report comes before the run's result, and with each heartbeat when they changed, and again every 10th heartbeat even when they didn't, so a report the control server couldn't store or ignored is taken from a later one; an unchanged report writes nothing. A report may change a machine's pinned keys at most once a minute: a change sooner is ignored and made by the agent's next report. A machine keeps its 32 newest retired keys. It sends them only to a control server of its own version, since an older one closes the tunnel on a message it doesn't know. A report for an id no server has, or a terminated server, is ignored. A server whose agent hasn't reported its keys yet, such as one made before host key checks whose agent hasn't upgraded (§7.6.4), is refused like a mismatch, and the key it presented waits on "Needs attention" as pending until the agent reports or an admin decides. That can last beyond a normal upgrade: for good when the agent can't replace its binary (a read-only install), for an hour after an upgrade that failed, and longer across a large fleet whose downloads queue behind the binary download limit. After the first upgrade to a version with host key checks, every existing server shows a pending key until its agent upgrades and reports. The "Needs attention" card marks a key whose server's agent runs another version than the control server, or never connected, and says to wait for its report rather than accept the key. Adopting an instance under the id its label names (§7.34.3) forgets the keys pinned for that id, since its agent joins afresh and reports its own; a start with a fresh join token (§7.4.5) keeps them.
- **Agentless hosts.** An admin pastes the host key, or a `known_hosts` line, when registering the host (§7.35.1); a discovered host takes the key its cloud reports, when it reports one (§7.35.13). Without a key, the first connection the gateway makes records the key the machine presents as **pending** and goes no further. An admin sees its fingerprint and accepts it (audited, `host_key.accept`), and the UI recommends pasting the key at registration instead, since a key accepted on first use can't be told from an attacker's.
- **A key that doesn't match** blocks every connection to that machine (sessions, jobs and health checks stop at the key check), is audited (`host_key.mismatch`, with the presented fingerprint), alerts admins (§7.22) and appears on "Needs attention" (§14.6), with the pinned and presented fingerprints, until an admin accepts the new key (audited), dismisses it (audited, `host_key.dismiss`: it isn't pinned, and connections presenting it stay refused) or deregisters the host (§7.35.11). A presented key is held as a record of the mismatch and pinned only when accepted; accepting it replaces every key pinned for the machine with that one, and an agent's next differing report replaces them again. A machine holds at most 8 keys waiting at once, and the mismatch is audited once for each new key, not for each refused connection. The refused user sees one line naming the server and the presented fingerprint, with the code `host_key_unknown` when nothing was pinned and `host_key_changed` otherwise, telling them to try again shortly or ask an admin. Admins decide from the page, the API (Â§13.2) or the CLI (`tidepool host-keys list`, `accept` and `dismiss`). Mismatches of agent-run machines are accepted by an admin the same way; the automatic acceptance above applies only to what the machine's own agent reports.

> **⚖ Trade-off.** Accepting the host keys an agent reports without an admin's decision, and accepting an agentless host's key on first use, both trust the first thing seen. We allow them because requiring an admin to verify every key by hand would stop servers from being usable the minute they boot, and agentless hosts from being registered by anyone who does not have the key to paste. The first is bounded by the agent's authenticated tunnel, and the second is audited and the UI recommends pasting the key.

### 7.12 Direct SSH

When a template allows direct access (`network.direct_access`), the server's owner can SSH straight to the server's address with their own keys, and each session is recorded by the agent under the template's policy (§7.15.1). Recording here is best effort (§7.6.5).

- **Keys.** The plan (`GET /agent/bootstrap`, §13.12) carries the owner's registered keys (`direct_keys`), none when the template doesn't allow direct access or the owner is disabled, the recording policy (`recording`) and what the keys may forward (`direct_port_forwarding`, `direct_agent_forwarding`): everything for an admin, and otherwise the owner's `port_forwarding` and `agent_forwarding` permissions (§7.11.4), nothing when they can't be read. Each time it reads its plan the agent writes the keys to `/etc/ssh/tidepool_authorized_keys/<login>` (root's, mode 0644, in a folder of mode 0755), which sshd reads (§7.11.3), each as `restrict,pty[,port-forwarding][,agent-forwarding],command="<agent binary> session-record" <key>`, so every login runs the recorder and nothing else, with no X11 forwarding and no `~/.ssh/rc`. sshd runs a forced command through the account's login shell, which is Tidepool's (§7.9.2): it runs the recorder before anything of the user's. The agent writes keys only for an account whose login shell it has made Tidepool's; until the account step has made the account, the file holds none, and the agent reads its plan again once the step has run. A key that doesn't parse is skipped, and a key given twice is written once. The plan carries no keys for an owner of the auth proxy whose proxy sign-in is stale, whose keys the gateway refuses too (§7.26.3). When the control server can't read whether the owner may log in directly, or what they may forward, it fails the plan's request, so the agent keeps the keys it has and asks again rather than take them away. Only the owner logs in directly; other users reach the server through the gateway.
- **Changes.** Adding or deleting a key, disabling or enabling the owner, unlinking their proxy identity, and a change to their permissions or role tell the agents of the owner's servers to read their plans again, over each tunnel's refresh stream (§7.6.2): at once, tried again after 5 and 10 seconds. A list of the owner's servers that fails is tried again after 1, 2 and 4 seconds. An agent whose read of its plan fails tries again with its backoff, and every agent also reads its plan every 5 minutes while its tunnel is open. An agent whose tunnel is down reads its plan when its next tunnel opens, and until then the keys it last wrote keep working. When the plan takes a key away, or takes away a forwarding a key allowed, the agent ends every open direct session of the account, with `tidepool: access to this server was changed or taken away, so the session ended` and the end reason `access_revoked`, as the gateway closes a user's connections. It also sends `SIGTERM` to every sshd connection process of the account's uid (`sshd` or `sshd-session` in `/proc`) except those whose TCP peer is one of the agent's own loopback connections, which carry the gateway's sessions, so a connection that only forwards (`ssh -N`), and forwarded channels a recorder left, end too. The agent tells sessions apart only by the user the socket's peer credentials name, which the user can't forge, so deleting one key ends the owner's direct sessions of their other keys too; a key added, or a forwarding granted, ends nothing. An agent compares each plan with the keys it last wrote, read back from the file when it starts, so a key taken away while it was restarting still ends the sessions opened meanwhile.
- **Recording.** `tidepool session-record`, run by sshd as the user, connects to the agent's Unix socket (`/run/tidepool-agent/sessions.sock`, mode 0666 in a folder of mode 0755), which reads the caller's uid from the socket (`SO_PEERCRED`) and refuses any uid but the account's. A Hello that starts a session is refused past 64 at once for the account, then 10 a second, enough for tools that open many sessions at once, such as VS Code's Remote-SSH or Ansible. The recorder runs what sshd was asked for with the account's own shell (§7.9.2): a login shell, a command with `<shell> -c`, or the sftp subsystem. The subsystem is only a command whose program is `internal-sftp`, one of the paths distributions put `sftp-server` at, or the program the `Subsystem sftp` line of `/etc/ssh/sshd_config` names (or a file it includes, before any `Match`), with no shell syntax. It runs with its arguments, with the first `sftp-server` found in place of sshd's `internal-sftp`. Any other command is a command. With a terminal it makes its own pseudo-terminal for the session. It sends the session's start, everything it sends and receives, resizes and its exit to the agent before passing them on, and the agent watches it as the gateway watches a session (§7.15.2): the same asciicast format, policy, file transfer metadata and markers, kept in the agent's spool (`<state dir>/sessions`, mode 0700, at most 1 GiB in all and 1 GiB per recording). Recording fails closed: a session is refused with `tidepool: <reason>` on stderr and exit status 1 when the agent isn't running, doesn't know the server's policy yet, its spool is full, or the recording can't be made, under every policy, `off` included, since the session's metadata is recorded too; a session whose recording fails later, as one whose write would pass either limit, ends with the reason and `recording_failed`. A control server that can't be reached refuses nothing; the spool holds the session until it can. A client that hangs up (`SIGHUP` to the recorder, or a write to the client that fails) ends the session with `client_closed`, and `SIGTERM` to the recorder ends it with `target_closed`. Either way the session's processes get `SIGHUP`, what still runs 5 seconds later is killed, and the recorder gives up on them 5 seconds after that. The agent ends, every minute, a spooled session no recorder holds and none may resume, as one whose end couldn't be saved on a full disk, with `recording_failed`.
- **Agent restarts.** An agent that stops, as when it upgrades itself (§7.6.4), leaves open the sessions it can resume, which are every session but a file transfer's, whose checks follow the stream from its start. Every 256 KiB of a session it takes, and every 30 seconds while some of it isn't saved, the agent writes the recording to its file, saves how much of the session it holds and tells the recorder. The recorder holds what the agent hasn't said it saved, at most 1 MiB, and waits for more room rather than pass more on. When the agent goes away, the recorder passes nothing on and tries the socket every 500 ms for 60 seconds. The next agent cuts each such recording back to what was saved and keeps the session for 60 seconds. A recorder that comes back with the session's token (32 random bytes, which the agent keeps only as a hash) resumes it: it sends what lies past what the agent saved, and the session goes on, with a marker in the recording. The recorder waits up to 2 minutes for the agent's answer, while the agent reads the recording through to check it, and an attempt that began within the 60 seconds finishes. A wrong token doesn't extend the 60 seconds, and the third wrong attempt ends the session. A refresh that takes access away (§7.12, changes) ends the account's sessions waiting to be resumed too. A session that isn't resumed in time ends with `recording_failed` and an incomplete recording, and its recorder ends it with `tidepool: the Tidepool agent that records this session stopped, so the session ended`. An agent that stops with a session it can't resume ends it the same way. While a session is open, the agent sends only as much of its recording as it saved.
- **Upload.** The agent sends its spool to the control server over the agent listener while its tunnel is open (§13.12): at once, when a session starts or ends, and every 5 seconds. It reports each session's start (`POST /agent/sessions`, keyed by the agent's own id for it, so a report sent twice names one session), then its recording in pieces of up to 1 MiB from where the control server's copy ends (`POST /agent/recordings/{session}?offset=`, each piece fsynced), then its end with the recording's size and SHA-256 (`POST /agent/sessions/{id}/end`), and drops it from the spool once the control server has the end. A recording whose size or hash differs from what reached the control server is cut to its last whole line and marked incomplete. The control server takes at most 256 open direct sessions per server, 2 pieces at once from one agent and a burst of 32 then one each 250 ms, and from one agent a burst of 64 session starts and ends, then one each 250 ms. Past those it answers `429` with a `Retry-After`, which the agent honours, and otherwise retries with its backoff (§7.6.2).
- **Sessions.** Direct sessions have the path `direct` and the usual kinds (`ssh`, `exec`, `sftp`, `mosh`, §7.15.2), are listed beside gateway sessions marked "recorded by the server's agent", and are audited (`session.start` with `"path": "direct"` and the key's fingerprint marked unverified) and posted to the activity feed (`direct ssh session started`). They keep the server active through the agent's heartbeats (§7.6.3). A warning before an idle or lifetime action, or a pause's end (§7.22), is written to the terminal of each open direct session but file transfers, as a `tidepool:` line on the session's stderr. The control server doesn't close a live server's open direct sessions when it restarts; its agent ends them. Every minute, and when it starts, it ends the open direct sessions of a server that is terminated or gone with `target_closed` (at start, `server_restart`), its recording cut to its last whole line and marked incomplete. They don't count toward `max_per_user` (§7.11.6), which the gateway counts as connections open, while direct sessions reach the control server only after they start, or not at all while it can't be reached.
- **Not covered.** A user with a shell can start programs that outlive the recorder, run their own `mosh-server` or sshd on another port, or tunnel with the forwarding their keys allow; these aren't recorded. Root on the server can change the login shell, the keys file or sshd's configuration (§7.6.5). Templates that need every session recorded turn direct access off (§7.6.5).

### 7.13 Mosh

#### 7.13.1 Why mosh needs special handling

Mosh uses SSH only to start: the client runs `mosh-server` on the target over SSH, `mosh-server` opens a UDP port and prints a session key, and from then on the client talks to that UDP port directly, encrypted with that key. An SSH gateway sees only the start. A plain UDP relay could forward the packets, but it cannot read them, so it cannot record the session or see its activity.

#### 7.13.2 Mosh through the gateway

Tidepool runs `mosh-server` on the control server. When a user runs `mosh brave-otter@gateway`, the gateway handles the `mosh-server` exec request itself: it starts a `mosh-server` process whose child is Tidepool's own SSH hop to the server, the same hop a gateway SSH session uses. The mosh client talks UDP to the control server; the hop from the control server to the server is ordinary SSH, recorded and counted like any other gateway session. Mosh's roaming and local echo still work, because they only matter between the user and the control server.

The bootstrap is an ordinary gateway connection, so it authenticates exactly as SSH does (§7.11.3) and is routed by the same address forms (§7.11.2), with a stopped server started or waited for first (§7.1.3). An exec request whose command's first word is `mosh-server` (by any path), as the first start request of a session channel of an SSH client's connection, is never sent to the server, whatever follows that word; one the gateway can't read is refused. Once the gateway has taken such a request, the channel takes no other request from the user. A session that can't hand over a counted session slot (below) starts no `mosh-server`. The gateway reads it as mosh's own client writes it: `mosh-server new`, then `-c` (the number of colors, 0 to 256), `-l NAME=VALUE` (the client's locale variables, `LANG`, `LANGUAGE` and the `LC_` ones, each at most 256 bytes without control characters), `-s`, `-i`, `-p` and `-v`, then `--` and a command. `-s`, `-i`, `-p` and `-v` are read and ignored, since the gateway picks the address and port itself. A command line with anything else, including shell syntax outside quotes, is refused, and so is the form `--experimental-remote-ip=remote` sends; the default (`proxy`) and `local` work. The gateway then runs `mosh-server new -p <low>:<high> [-i <address>] -c <colors> -- tidepool mosh-attach` with a minimal environment (`PATH`, a UTF-8 `LANG` and the two variables below), where `-i` is the host of `server.ssh_listen` when that names an IP address other than the unspecified one. `mosh-attach`, the child `mosh-server` runs in its terminal, is the Tidepool binary itself. It connects back to the control server over a Unix socket in a folder of mode 0700 that the server makes in the system's temporary folder at start (or in `/tmp`, when that folder's path is too long for a socket or the folder can't be made there), so no other local user can reach it, and presents a token the gateway made for this bootstrap (32 random bytes, in its environment, never on a command line). Before it sends anything, `mosh-attach` checks that the socket is served by the control server's own user (from the socket peer's credentials), and before each bootstrap the gateway checks that the folder is still the one it made, owned by its user with mode 0700, and refuses mosh otherwise. So a folder removed and made again by another local user gets neither the token nor the user's keystrokes. A token is good once and only for the bootstrap it was made for, and only until its session opens or is given up; a connection to the socket that doesn't send a valid token within 10 seconds is closed with nothing opened, and at most 16 may be waiting at once. The bootstrap waits at most 10 seconds for `mosh-server` to print its port and key, then prints `MOSH CONNECT <port> <key>` and exits 0, so the mosh client starts. `mosh-server` starts `mosh-attach` only once the mosh client reaches it over UDP. A client that doesn't within 45 seconds gives the session up: its token stops working, its session slot stops counting, and the gateway stops that `mosh-server`. That is inside `mosh-server`'s own 60 seconds for a client that never comes, so the process the gateway stops is still that `mosh-server`. A control server that is killed or crashes stops none: a `mosh-server` whose client never came then holds its port until its own 60 seconds end. A server that can't make the socket logs a warning and refuses bootstraps, as without `mosh-server`. A socket that is removed while the server runs (by a cleaner of the temporary folder, say) is logged as an error, and bootstraps are refused until the server restarts; the socket failing otherwise stops the server, as the gateway's listener failing does.

`mosh-attach`'s connection then opens the mosh session on the server through the gateway, as the web terminal's does (§7.14): an in-memory connection to the same server, for the same user, routed, hopped with a certificate whose host key check (§7.11.7) and limits apply, audited as `gateway.connect` with `"via": "mosh"` and the bootstrap's key fingerprint, and closed when the user is disabled, the bootstrap's key is deleted, their proxy identity is unlinked or the gateway stops. It is refused, and audited, when by then the bootstrap's key was deleted or the user disabled, and refused as a temporary failure (`mosh_failed`) when the key can't be read. It asks for a terminal of the type and size `mosh-server` gave `mosh-attach`, kept current as the client resizes, sends the client's locale variables as `env` requests (a server whose sshd doesn't accept one goes on without it), and runs the login shell, or the command after `--` with the terminal. A session that can't open writes `tidepool: <reason>` to the mosh client's terminal and ends. A bootstrap the gateway refuses gets `tidepool: <reason>` on stderr and exit status 1, which the mosh client shows, and is audited as `gateway.refuse` with `mosh_unsupported`, `mosh_no_ports`, `mosh_unavailable` (a gateway without `mosh-server`, which logs a warning at start) or `mosh_failed`, within the user's refusal budget. The bootstrap itself is no session of its own (§7.15.2). A mosh session's connection can't forward ports or the agent, and a `mosh-server` command inside it goes to the server.

The session ends when its shell or command on the server ends, or when the gateway ends it: at its limits (§7.13.3), or because the user may no longer connect, or because the control server stops. `mosh-attach` then exits, `mosh-server` tells the client and exits, and its UDP port is free again. A mosh client that goes away without ending the session doesn't end it, so the user can roam or resume after a suspend; the session lasts until its limits end it.

#### 7.13.3 UDP ports and limits

`mosh-server` processes on the control server use the configured UDP port range (`server.mosh_udp_ports`, §7.25.1), default 60000-61000. The gateway runs at most as many mosh sessions, starting or open, as the range has ports, and refuses a bootstrap past that with `every mosh port of the gateway is in use; try again later`. A user has at most 4 mosh sessions starting (whose client hasn't reached `mosh-server` yet) at once, and a bootstrap past that is refused with `mosh_no_ports` too, so one user can't hold most of the range with clients that never come. Mosh sessions count toward the per-user session limit (§7.11.6), and toward the user's connection limit (§7.11.1), as web terminal sessions do. A mosh session takes over its bootstrap's session slot, so it counts once, from when the bootstrap's channel opened until it ends or is given up, and its max session duration counts from then too; a user one session below their limit can still start mosh. Its warnings and its end are written to its terminal. The idle-session disconnect applies, counting the input mosh relays; there is no other timeout for a client that went away, so a session whose client never comes back holds its port until its template's max session duration, or its idle disconnect when the template sets one. The Docker container uses host networking so this range is reachable (§15).

#### 7.13.4 Direct mosh

When a template allows direct access, the owner can run mosh straight to the server; the agent records it like a direct SSH session (§7.12). The recorder reads the client's `mosh-server new` command as the gateway does (§7.13.2) and runs `mosh-server new -c <colors> [-l NAME=VALUE ...] -- <agent binary> session-record --mosh [-- <command>]`, so the recorder is the program in mosh-server's terminal and the session is recorded with the kind `mosh`; the bootstrap itself is no session. `-s`, `-i` and `-p` are read and ignored, so `mosh-server` picks its address and port as it does by default. Unlike the gateway, the recorder takes the form `--experimental-remote-ip=remote` sends, printing `MOSH SSH_CONNECTION <SSH_CONNECTION>` as that form's command would. Its refusals name Tidepool, not the gateway. It runs `mosh-server` only by absolute path, the first of `/usr/bin/mosh-server`, `/usr/local/bin/mosh-server` and `/bin/mosh-server`, so the session's `PATH` can't put another program in its place. A server without one refuses the bootstrap.

### 7.14 Web terminal

The server's detail page and the Connect menu open a terminal in the browser. It is xterm.js over a WebSocket to the control server (`GET /api/vms/{id}/terminal`, §13.6), which makes the same SSH hop to the server as a gateway session. Web terminal sessions are recorded, count as activity, and count toward session limits like any other session. The terminal works on phones and tablets, with an on-screen key bar for keys mobile keyboards lack: two fixed rows of six keys (Esc, Tab, Ctrl, Alt, the arrows, `|`, `~`, `/`) and a key that hides the system keyboard.

The terminal is a shell on the caller's own server, as `ssh <id>@gateway` with a terminal would open: the server's detail page offers "Open web terminal" to its owner while it isn't terminating or terminated, and the page (`/vms/{id}/terminal`) answers `404` for a server the caller can't see and `403` for one they see but don't own, admins included. Connecting takes the gateway's path to the server, so a stopped server or one on its way to running follows `connect.on_stopped` and is waited for in the terminal (§7.1.3), the connection counts toward the user's connection and session limits (§7.11.6), it is audited as a `gateway.connect` with `"via": "web"`, signing out or being disabled ends it, and the session is recorded with the kind `web` (§7.15.2). A refusal is written to the terminal as `tidepool: <reason>`. When the session ends the page says how (`Session ended: exit 0`, or `Disconnected`) and offers Reconnect, which opens a new session; there is no resume. On a phone the key bar's Ctrl and Alt apply to the next key typed, from the bar or the keyboard, and show they are on until then; they never apply to a paste, a mouse report or the terminal's own replies, and with an arrow they send xterm's modified form (`CSI 1 ; 1+(Alt 2)+(Ctrl 4) letter`). Typing in the terminal keeps the user signed in (§13.6), and its colors follow the theme, including the system's light or dark.

> **⚖ Trade-off.** xterm.js is larger than the rest of the UI's JavaScript put together. It is loaded only on pages that show a terminal or a live session, outside the main asset budget (§11), so the rest of the UI stays small.

### 7.15 Session recording and playback

#### 7.15.1 Policy

Each template sets the recording policy:

- `off` - no terminal capture; session metadata (who, when, where, how long) is still recorded;
- `output` - terminal output with timing;
- `output_input` - terminal output and keystrokes with timing.

The policy is read from the server's template version when each session starts. Keystrokes are captured only for sessions with a terminal (a PTY); a command without one records its output only, even under `output_input`, since its input is usually data piped to it rather than typing.

> **⚖ Trade-off.** `output_input` captures everything a user types, including secrets typed at prompts that do not echo. We make it a per-template choice rather than a global one so that admins can capture input only where an audit need outweighs that risk, and the template editor says so next to the setting.

#### 7.15.2 Format and capture

Recordings use the asciicast v2 format: a header with terminal size and metadata, then timed output events (`o`), input events (`i`, when captured) and resize events (`r`). Tidepool also writes its own events into the stream as markers: the session's start, joins and leaves (§7.17), termination warnings, and how the session ended (`session ended: exit 0`, a signal, the client disconnecting or the server closing the connection).

Gateway, mosh and web terminal sessions are captured on the control server. A mosh session is captured from its SSH hop to the server, like a gateway session: what the server's shell writes, and under `output_input` what the user types as mosh relays it, never mosh's own UDP stream. Direct sessions are captured by the agent (§7.12), with the path `direct`. Non-PTY exec sessions record the command line, exit status and byte counts, and their output when the policy is `output` or higher. File transfers and port forwards are metadata only (§7.11.4): the sftp subsystem, and exec sessions whose command is shaped exactly as OpenSSH's scp and rsync clients send it, once their first bytes show they speak their protocol; scp and sftp sessions also list their files, and one that stops speaking its protocol is recorded under the policy from there. Shell, exec and subsystem requests the gateway can't read are refused.

**Sessions.** Each shell, command or subsystem on a connection is a session (§10.1), with its kind (`ssh` for a shell, `web` for a web terminal's shell, `mosh` for a mosh session's shell or command through the gateway, `exec`, `sftp`), whether it had a terminal, its command line (cut to 4KiB), its exit status, the bytes each way and why it ended: `exit`, `signal`, `client_closed`, `target_closed`, `gateway_closed` (Tidepool closed the connection, as it does when it shuts down or the user is disabled, their key deleted, their proxy identity unlinked or a forwarding permission the connection had taken away), `recording_failed`, `server_restart`, `max_duration`, `idle_disconnect` (§7.11.6) or `access_revoked` (a direct session its agent ended when the owner's key or a forwarding permission was taken away, §7.12). Forwarded channels are sessions of kind `forward` or `agent`, kept as metadata only (§7.11.4). A session's user, the owner of its server and admins see it and its recording, as servers are seen (§13.2), until the permission sets of §7.30.2 refine it. Its start and end are audited (`session.start`, `session.end`) and posted to the activity feed (`ssh session started`, `ssh session ended  4m12s`).

**Writing.** A recording is written as the session runs, through a 64KiB buffer flushed when full and at least once a second, and flushed, fsynced and closed when the session ends, however it ends. Its file is created with mode 0600, and its size and SHA-256 are stored with it. Recording fails closed: when the file can't be created, the shell, command or subsystem is refused with `tidepool: <reason>` on stderr and exit status 1, as a refused connection is (§7.11.3), and audited as a failed `session.start`; when a write or fsync fails mid-session, the session ends with that message, what was written is cut to its last whole line so it still plays, fsynced and kept, and the recording is marked incomplete. A control server that stops while sessions run closes them at its next start with `server_restart`, at the time of the recording's last write, cutting each recording to its last whole line and marking it incomplete; a file it can't repair is logged and its recording marked incomplete, and it goes on starting. Recording files no session names, left by a crash between making the file and recording it, are removed at start once they are 10 minutes old. Recording files are opened without following symbolic links, and a downloaded recording is sent with `X-Content-Type-Options: nosniff`.

#### 7.15.3 Live view and playback

- **Live view.** Users permitted to view a session can watch it as it happens from the server's page (§7.17.2).
- **Playback.** The session player (§14.4) uses asciinema-player, with a timeline that marks Tidepool's events, speed control, and jumping to search hits (§7.30). The player shows markers before the recording's last event, so the end marker is in the file but not on the timeline.

### 7.16 Recording retention and archive

Recordings are written under `/data/recordings` as sessions run, and follow the Logpond archive model (Logpond §7.9, §7.10):

- **Archive** to the configured backend, S3-compatible storage or a script, after 7 days (default).
- **Delete the local copy** after 30 days (default), once archived.
- **Delete from the archive** after 1 year (default).
- **Rehydrate** an archived recording for playback; rehydrated copies are deleted again after the local retention.
- **Legal hold** exempts a recording from every deletion (§7.30.4).

**Per template and profile.** The three values (archive after, delete the local copy after, delete from the archive after) are the global ones of `retention.recordings` (§7.25.1) unless a template (§7.2) or a host profile (§7.35.2) sets its own `recording_retention` (`archive_after`, `local` and `archive`, each unset one inheriting the global value). When a session starts recording, the values of its template or profile at that moment are stored with the recording (§10.1), and those are the values that apply to it, whatever the template or profile or the global values say later: publishing a new version changes the recordings made after it. A rehydrated copy follows the stored local value.

**Floor.** `retention.recordings.floor` sets minimums for the local and archive deletions (`local` and `archive`, unset by default so there is none). A template or profile that sets a value below the floor is refused with `400`, naming the key (a declared one is listed with the problem, like any other, §7.2). The floor is also applied when a deletion is due, so a recording is never deleted earlier than the floor as it is then, even when it was recorded under shorter values or the floor was raised afterwards. Legal hold still wins over every value and the floor.

> **⚖ Trade-off.** Recordings are the one kind of state that does not live in the database (§7.33), so recordings that have not been archived yet exist only on the control server's disk. We accept this because recordings are by far the largest thing Tidepool keeps and grow with every byte of terminal output: in SQLite they would grow the database by orders of magnitude, send every byte through continuous replication (§7.33.2) and into every snapshot, and make archiving a delete-and-vacuum of a large database. As files they are plain asciicast that plays without Tidepool. The archive delay is configurable for operators who want recordings off the host sooner.

**Disk full.** Tidepool keeps a free-space reserve on the control server's disk (`retention.recordings.disk_reserve`, default 5GB). Below it, new sessions are refused with a message saying why, and admins are alerted (§7.22). Sessions already running keep recording until 1GB is free, and then end with a message in the session. Tidepool never deletes recordings ahead of their retention to make room.

### 7.17 Shared servers and live session join

#### 7.17.1 Sharing

A server's owner can share it with other users, or with groups (§7.26.5), by granting a permission set (§7.26.4). Group grants follow membership: a user added to the group gets access at once, and a user removed loses it. Admins define the permission sets that can be granted, for example "viewer" (watch sessions), "user" (connect) and "co-owner" (connect, pause, stop, share, manage previews). Each user who connects to a shared server gets their own account and home on it (§7.9.3).

#### 7.17.2 Joining live sessions

A user with the permission can ask to join another user's live session, as view-only or read-write, from the server's page, the CLI (`tidepool sessions join`), or the gateway (`ssh join+<session-id>@gateway`). Every join needs the session owner's approval: the owner gets a prompt in their terminal (and on the server's page) naming who wants to join and how, and accepts or declines. The owner sees a banner when someone joins or leaves, and joins and leaves are written into the recording (§7.15.2) and the audit log.

**Admin watching.** Admins can watch any live session view-only without asking and without a banner. Each silent watch is written to the audit log with the admin, the session and the times. Read-write joins by admins go through the owner's approval like anyone else's.

> **⚖ Trade-off.** Silent admin watching means a developer cannot always know who is watching. We allow it because a banner would defeat its use in investigating an incident, and make it accountable instead: every silent watch is in the audit log.

### 7.18 HTTP port previews

#### 7.18.1 URLs

A preview forwards a URL on the control server to a port on a server. The default URL is `<port>-<vm>-<user>.<domain>`, for example `3000-brave-otter-jose.preview.example.com`. The owner can choose a custom subdomain, which replaces the `<port>-<vm>-<user>` part and must be unique in the installation. TLS is the operator's: a wildcard certificate for the preview domain, or TLS ending at a reverse proxy in front of Tidepool (§15.5).

#### 7.18.2 Access

For each preview the owner chooses **private** (signed-in users with access to the server) or **public** (anyone with the link). A template can force one of the two, in which case the choice is not offered.

#### 7.18.3 Behavior

- WebSocket upgrades pass through, for dev servers with hot reload.
- Each preview has a rate limit, default 100 requests per second with a burst of 200. Private previews are exempt unless their template sets a limit.
- Preview traffic counts as activity when the template enables that signal (§7.7.1).
- Raw TCP ports (for example a database) are forwarded through the CLI only: `tidepool forward brave-otter 5432` listens locally and tunnels to the port through the gateway.

### 7.19 Secrets

#### 7.19.1 Principle

Tidepool never holds secret values. It keeps only where secrets are and how they map onto a server; the agent fetches the values straight from the secret store during bootstrap and on each start. There are two opt-in exceptions: stored credentials for secret stores that can't federate (§7.19.4) and credentials the gateway injects for agentless hosts (§7.19.5), which it holds in memory for one login only.

#### 7.19.2 Model

The model follows External Secrets Operator's, without depending on it:

- A **secret store** is a backend's configuration: type (Vault, AWS Secrets Manager, GCP Secret Manager or Azure Key Vault), address, the audience Tidepool's identity tokens for it carry (§7.19.3), such as `sts.amazonaws.com`, and the role they are accepted under. Admins define stores.
- A **secret ref** maps a path in a store to an environment variable or a file (path, mode) on the server. Templates have refs, and users have their own refs, which apply to every server they own.

Tidepool's clients for the four backends are its own small implementations; it does not import ESO's provider packages, which depend on Kubernetes.

#### 7.19.3 Identity

Tidepool is an OIDC issuer. For each server it signs a short-lived identity token with the claims `user`, `template` and `vm`, published under its issuer URL with a JWKS endpoint (§13.12). The agent presents this token to the secret store: Vault's JWT auth, AWS `AssumeRoleWithWebIdentity`, and GCP and Azure workload identity federation. The store's own policy uses the claims to scope access, for example limiting each user to their own paths.

- **Issuer.** The issuer URL is `server.public_url` without a trailing slash, with any path it has; a proxy that serves Tidepool under a path strips it. The discovery document is at `<issuer>/.well-known/openid-configuration` and the keys at `<issuer>/oidc/jwks`, both public and cached for an hour (`Cache-Control: public, max-age=3600`). A reloaded `public_url` applies at once. While `public_url` is empty there is no issuer: both answer `404`, and no token is issued. An `http` issuer works for Vault, but AWS, GCP and Azure accept only `https`, so the server logs a warning when `public_url` is `http`, at startup or on a reload that changes it.
- **Token.** A JWT signed RS256 by the OIDC signing key (§8.7.1), valid for 10 minutes, with the claims `iss`, `sub` (`vm:<server id>`), `aud`, `iat`, `nbf` (both the time it was issued), `exp`, `jti`, `user` (the owner's username), `template` (the template's name; renaming a template changes it in later tokens), `vm` (the server's id, since names are reused after termination) and `store` (the store's name). Its header's `kid` names the key.
- **Audience.** The agent asks `POST /agent/identity-token` for a token for a store by the store's name; the token's single `aud` is the audience that store's configuration names (§7.19.2), never one the agent picks. Tidepool first finds the server, refusing one that is being terminated or whose owner is disabled, and then the store, refusing a store the server doesn't use the same way as one that doesn't exist, so an agent can't learn which stores exist. Only servers' agents get tokens: a host's agent is refused.
- **Store policies.** The audience only says which store a token is for. A store's trust policy must also check `sub`, `user` and `template`, not only `aud`, and each store should have an audience of its own where its backend allows it, so a token for one store isn't accepted by another.
- **Keys.** The JWKS names each key by its `kid`, the hex SHA-256 of its public key, which `pki_keys` records. It is a list: while the key is rotated it holds the next, active and retiring keys (§8.7.4); since stores cache it for an hour, a new key is published at least an hour and a minute (two hours by default) before it may sign, and a key removed from it stays trusted for up to an hour.
- **Limits and audit.** An agent may get 30 tokens a minute; refused requests don't count. Each token issued is audited (`oidc_token.issue`) with its `jti`, subject, audience, store, key and expiry, never the token, and a token whose entry can't be written isn't handed out. Refusals are audited too.

#### 7.19.4 Stored-credential fallback

For a backend that cannot accept a federated token, an admin can opt in to a stored credential for that store. This breaks the principle of §7.19.1 for that store, and the admin UI marks such stores.

> **⚖ Trade-off.** A stored credential makes Tidepool a holder of a secret that can read other secrets. We allow it, opt-in and per store, because some teams' secret stores offer nothing else, and refusing would push those teams to put secrets in dotfiles.

#### 7.19.5 Injected credentials for agentless hosts

Some agentless hosts (§7.35.1) can't trust Tidepool's SSH CA, so the gateway can't log in to them with a certificate. For those, a host profile can opt in to **injected credentials** (§7.35.2), for mapped logins only (§7.35.3):

- The profile maps each login it covers to a secret ref (§7.19.2) that holds a private key or a password, and says which. A login the profile doesn't map still uses a certificate.
- For each session, the gateway fetches the secret from the ref's store with Tidepool's own identity, the OIDC identity token of §7.19.3, whose claims name the user, the host profile and the host so the store's policy can scope access, and logs in to the host with it.
- The user never sees it. It is held in memory only for that login and cleared once the login completes; it is never stored, logged or shown, not in the database, the recording, the audit log or an API response.
- The session's audit entry names the ref used, not the value.

The admin UI marks profiles that use injected credentials, and the hosts that use those profiles, the way it marks stores with a stored credential (§7.19.4).

> **⚖ Trade-off.** Injected credentials bend the principle of §7.19.1: for the length of a login the control server holds a secret value, so a compromised control server can fetch and use the credentials of every profile that uses them. We allow it, opt-in per profile and for mapped logins only, because a host that can't trust the CA leaves only a shared key or password, and the alternative is each user holding and typing that secret, which is far worse: they see it, copy it, and keep it after they lose access. With injection the secret stays in the store, is fetched under Tidepool's identity and never reaches a user, and every use is audited by user and ref.

### 7.20 Dotfiles, setup hooks and devcontainers

#### 7.20.1 Dotfiles and setup hooks

Each user can set a dotfiles repo or a setup script. A dotfiles repo is cloned into the home and installed with the command the user sets; with no command set, Tidepool runs the first of `install.sh`, `bootstrap.sh` or `setup.sh` it finds, and only clones when there is none. It runs when the user's home is created, never again on its own; users re-run it from the CLI (`tidepool dotfiles run`) or the server's page. A failure is shown in the progress log and does not fail the server.

#### 7.20.2 Template setup script

The template's setup script runs on every new server (and on pool servers before claim, §7.5) as root, before the user exists, once: the agent records in its state directory that it ran, and doesn't run it again after a start. It is written to a private file in the agent's state directory, run with `/bin/sh` from `/` with a plain environment, and removed after it runs; the end of its output, at most 4 KiB, is the step's detail in the progress log. A failure fails the bootstrap step (§7.34.1). Its output goes to a file in the state directory, which the agent removes once the script exits and, for one a stopped agent left, when it starts; a process the script leaves running, such as a daemon, must send its own output elsewhere, since what it writes to the removed file still takes disk space until it exits.

#### 7.20.3 Devcontainers

When the template supports devcontainers and the repo given at create has a `devcontainer.json`, the agent builds and runs the container after the clone. Sessions for that user then start inside the container. The server itself is reachable only by admins, or by users passing `--host` to the CLI or choosing "host shell" in the Connect menu when their permission set allows it.

### 7.21 Quotas and budgets

#### 7.21.1 Quotas

Quotas are set in the global defaults and can be changed per user or per group (§7.26.5); a user's own setting wins over their groups', and between groups the most generous limit applies. Each quota has its own action when exceeded: `warn` (notify the user and admins), `block` (refuse new servers and starts), or `stop` (also stop running servers after a warning).

| Quota                  | Default     | Default action |
| ---------------------- | ----------- | -------------- |
| Concurrent servers     | 3           | `block`        |
| Storage (home + data)  | 500G        | `block`        |
| Server hours per month | unlimited   | (set by admin) |
| Estimated cost per month | unlimited | (set by admin) |
| Concurrent jobs        | 5           | `block`        |
| Job hours per month    | unlimited   | (set by admin) |

Caps an admin sets for hours or cost warn at 80% of the cap (`quotas.warn_at`), as well as acting at 100%.

Between groups, the most generous setting is unlimited, then the larger limit, then the milder action (`warn`, then `block`, then `stop`). A membership through the auth proxy counts only while `auth.proxy.groups_header` is set, and deleting a group deletes its quota settings.

Quotas are checked on every create and every start, from the API, the CLI, the UI and the gateway's create and start on connect, in the transaction that makes the change, so two at once can't both slip past a limit. Concurrent servers counts the user's servers that are `pending`, `provisioning`, `bootstrapping`, `running` or `stopping` (a start leaves out the server it starts), and refuses the one that would go past the limit. Storage counts every home volume (one per provider and region the user has used; a network home isn't one and isn't counted, §7.9.6) and every data volume of the user's, attached or not, at its provisioned size (a `lost` one only when its provider can't delete it, §7.29), and every snapshot of the user's that isn't `lost`, at the size the provider reports for it, or the source volume's provisioned size when the provider reports none, so snapshots the provider doesn't size can't take a user past the quota (§7.29), and the user's sync home at the size the control server last measured (§7.9.5), and its snapshot pool likewise, with a sync home snapshot being taken at the home's measured size until it is copied (§7.29). A volume being deleted counts until it is gone. A create counts the volumes it would make, and growing a data volume checks the storage quota too, counting the new size from the check until the provider answers. Server hours and estimated cost count the current UTC calendar month from the cost ledger (§7.21.2); server hours leave out the time each server was paused (§7.8), at most `pause.max_total` a month, while its cost still counts, and a cost quota counts only servers whose provider reported an estimate. Concurrent jobs and job hours are stored and shown but not enforced until jobs arrive (§7.29).

A `block` or `stop` quota the create or start would go past refuses it with `409 quota_exceeded`, whose details name the `quota`, its `limit`, what is `used` and the `action`; the CLI suggests `tidepool quotas show`, and the UI and the gateway say which quota and by how much. A `warn` quota gone past, and an hours or cost cap past `warn_at`, let it through with warnings in the response (`warnings` on the action's answer), shown by the CLI, the UI and the gateway. Each warning is audited (`quota.warn`, actor system, target the user) and posted to the feed the first time in the month for that user, quota and level. Every 5 minutes Tidepool also checks each user with a live server: it gives the month's warnings, and when an hours or cost cap with the `stop` action is reached, stops the user's running and bootstrapping servers, audited as `vm.stop` with actor system and details `{"reason": "quota"}`.

Admins set quotas for a user or a group from the fleet page (§14.6), `PUT/DELETE /api/admin/quotas/{kind}/{id}/{quota}` (§13.8) and `tidepool quotas set KIND NAME QUOTA LIMIT --action ACTION` and `tidepool quotas clear KIND NAME QUOTA`; a limit is `unlimited`, a whole number, a size such as `200G`, or hours or dollars a month, and every limit but `unlimited` needs an action. Changes are audited (`quota.set`, `quota.unset`) and apply to the next create or start. `tidepool quotas settings` lists the defaults and settings, `tidepool quotas list` every user's use, and `tidepool quotas show` (`GET /api/me/quotas`) a user's own quotas, where each comes from and what they use.

#### 7.21.2 Cost estimates

Providers report a cost estimate as an output (`cost_estimate` in a script response or a module output, §7.3), as an hourly rate for the instance and a monthly rate for each volume. Tidepool accumulates these into a cost ledger to produce per-user and per-template estimates for budgets and the fleet page (§14.6). A volume's monthly rate, keyed by its provider id (or its kind, or the estimate's only rate), comes from its `volume-create` or `volume-resize` and from the create of a server it is attached to; it is range-checked as instance rates are, accrues from the volume's creation at the monthly rate over 730 hours, whether attached or not, and is billed to the volume's owner, counting toward their monthly cost but not toward a template's. Unclaimed warm pool servers count against the pool budget (`quotas.pool_budget_cents`, §7.5), not against any user's quotas.

The instance's hourly rate is kept from each create and start that reports one (a response without one keeps the last), and accrues while the server is `bootstrapping`, `running` or `stopping`; a stopped instance costs nothing. A period closes into the ledger when the server leaves those states, when its rate changes, and at each UTC month boundary, which splits it, and is billed to the owner, or to `pool` while it is an unclaimed pool server. Estimates are kept as fractional cents, so short periods at small rates aren't rounded away, and the API answers them to two decimals. A server whose provider reports no estimate accrues hours but no cost, and its cost shows as unknown. An estimate with a rate that is negative, not a finite number, or above the ceiling (1,000,000 cents an hour for the instance, that over 730 hours a month for a volume) is taken for a provider's mistake: it is dropped as if none was given and logged, so a broken or hostile provider can't skew budgets or quotas. Estimates are advisory: one that can't be recorded is logged and never fails the create or start. Volume rates accrue with data volumes (M8). The fleet page's estimate a month is the server's current hourly rate over 730 hours, a run rate rather than what it cost.

### 7.22 Notifications

- **In-session messages** before a stop or terminate (default 15 minutes and 1 minute before), before a pause expires, and before a session's max duration.

Warnings before an idle or lifetime action and before a pause ends are sent at each of the template's warning times (`warnings`, default 15 minutes and 1 minute). Each is recorded per server, timer, deadline and warning time (`vm_warnings`, §10.1), so it is sent once, also across restarts. A warning sent stands for its timer's later deadlines while the deadline moves later by less than the warning's time, as with a short extension or pause, or moves earlier, as when a pause is removed: it isn't sent again, and the action runs at its new deadline. A deadline that comes forward for another reason, as when an offline agent comes back, still waits until the warning sent for the later deadline has had its lead; only removing a pause early, after the warning was sent, brings the action forward without it, at once when its deadline has passed. A warning whose deadline has passed isn't sent, so none says "in 0 seconds". A deadline that moves later by the warning's time or more, as with activity or a long pause or extension, arms it again. When a timer none of whose warnings was sent has several due at once, as after a restart, the longest is sent, the action is put back by it (§7.7.2), and the shorter ones follow; when one of its warnings was sent, the shorter ones due are sent as one warning and the action isn't put back. An idle warning is sent only when the idle action would run before the lifetime action. A pause's warnings are sent only for a running server, only at warning times shorter than the pause, and not when an idle or lifetime action runs as the pause ends, whose own warning says more. Each warning goes:

- into every SSH, mosh and web terminal session the gateway carries to the server, as one `tidepool: brave-otter stops for being idle in 15 minutes` line on the session's stderr, which isn't recorded; file transfers and other subsystems get none;
- to the server's agent over its tunnel (a `notice` stream, §7.6.2), which writes the same line to the terminal of each direct session (§7.12); an agent that doesn't know the stream refuses it, and one whose tunnel is down misses it;
- to the activity feed, as one lifecycle entry (`warning  stops for being idle in 15 minutes`, action `vm.warning`), with no audit entry;
- to the server's page and home card, as a banner from the first warning until the action runs or the deadline moves by the warning's time (§14.3), and to the server's API and stream as its pending `warning` (§13.2, §13.11), which `tidepool info` and `tidepool list` show;
- and, once integrations arrive, to their channels (§7.32), from the same hook.
- **Webhooks, Slack/Discord and email** (§7.32) for termination warnings, quota and budget warnings, failures, and "needs attention" items for admins; access requests to their approvers; approvals, denials and grant expiry warnings to requesters; and break-glass alerts to every admin on every configured channel (§7.35).

Users choose which channels they get, among those the admin has configured.

### 7.23 CLI client

The CLI is the same binary (`tidepool`), authenticating with an API token (§7.26.3) that `tidepool login` creates through a browser sign-in.

| Group              | Commands                                                                                           |
| ------------------ | -------------------------------------------------------------------------------------------------- |
| Servers            | `login`, `create`, `list`, `info`, `ssh`, `mosh`, `stop`, `start`, `terminate`, `pause`, `resume`, `extend` |
| Sharing, previews  | `share`, `unshare`, `preview add`, `preview list`, `preview rm`, `forward`                          |
| Jobs, recordings   | `run`, `logs`, `recordings list`, `recordings play`, `recordings download`, `sessions join`         |
| Config helpers     | `ssh-config`, `keys add`, `keys list`, `keys rm`, `tokens`, `completion`, `dotfiles run`, `home apply` |
| Registered hosts   | `hosts list`, `hosts show`, `hosts enroll-token`, `hosts labels`, `hosts deregister`, `access request`, `access list`, `access approve`, `access deny`, `access cancel`, `breakglass` |

`tidepool ssh` and `tidepool mosh` wrap the system `ssh` and `mosh` through the gateway, so the user's own client, config and keys are used.

### 7.24 Web UI

The UI is server-rendered HTML with HTMX and Alpine.js, the stack and rationale of Logpond §11, and is fully usable on phones and tablets. Views:

- **Activity feed (home).** Recent lifecycle events and sessions across the servers the user can see, with the user's server cards on the side (§14.2).
- **Server detail.** State, timers, pause, progress log, sessions, previews, sharing and the Connect menu (§14.3).
- **Terminal.** The web terminal (§7.14).
- **Sessions.** Search and the session player, including live view (§14.4).
- **Account.** Display name and email, SSH keys, API tokens, dotfiles and install command, home files and uploaded archives (§7.9.2.1), saved home snapshots, default template and region, presets, notification channels, password. The account pages are tabs, one page each (§14.10).
- **Hosts.** Registered hosts with labels, profile, mode and health, connect buttons for hosts the user has grants on, and access requests and approvals (§14.7, §14.8).
- **Admin.** Templates and the template editor (§14.5), host profiles (§14.9), host join tokens, providers, secret stores, warm pools, fleet and quotas (§14.6), users and invites, groups, permission sets, "Needs attention", keys (§8.7.4), audit log. The admin pages share a sidebar with a link per page (§14.11), and the top bar's Admin link, shown only to admins, opens the users page.

The activity feed, timers, progress logs and server states update live over Server-Sent Events, and live session views over WebSocket (§13.11). For now the cards and the list reload what they show when a lifecycle entry about one of their servers reaches the activity feed's hub, or one of their servers' pending warnings (§7.22) changes, over `/ui/vms/stream`. The detail page follows the server's stream (§13.11): it appends each progress line as it comes, and reloads its panel on a state change, a warning or a `reset`.

**Activity feed.** The feed has its own table, `activity_events`, rather than reading the audit log: each entry is one line (kind, action, owner, actor, target and a short summary), recorded with the change it describes. Its kinds are `session`, `lifecycle` and `job`. "Mine" shows entries on the user's own servers and jobs, and entries the user caused. "All" shows every entry the user can see: everything for admins, and for developers their own servers and jobs plus the entries they caused, joined by shared servers once sharing (§7.17.1) and groups exist. A signed-in user starts on "Mine". The feed shows 50 entries at a time, newest first, with "Load more" for the next 50, and new entries arrive live at the top. Entries are kept for `retention.activity` (90 days by default) and deleted at startup and hourly in batches. A request nobody is signed in for sees no entries.

### 7.25 Configuration

Configuration is a YAML file (`/data/tidepool.yml`) plus environment variables (`TIDEPOOL_*`), with environment variables winning, in the Logpond style. The full reference is in §7.25.1.

`tidepool server` reads the file named by `--config` or `TIDEPOOL_CONFIG`, and `/data/tidepool.yml` when neither is set. It creates `storage.data_dir` (mode 0700) when it is missing, and keeps the database there as `tidepool.db`.

Every key has an environment variable named after its path, upper-cased with dots as underscores (`defaults.idle_timeout` is `TIDEPOOL_DEFAULTS_IDLE_TIMEOUT`). Lists are comma-separated. There are no shorter aliases: the path name is the only name, so `server.public_url` is `TIDEPOOL_SERVER_PUBLIC_URL`. The one variable without a YAML key is `TIDEPOOL_TOFU_STATE_KEY` (§7.33.1). Durations take Go's units plus `d` and `y` (365 days), and `off` for 0; sizes are binary (`20G` is 20 GiB). The file holds one YAML document; unknown keys and invalid values stop startup with an error naming each key, and an error never repeats a secret or a URL. `/data/tidepool.yml` may be missing, but a file named explicitly must exist, and a reload fails if the file it started from is gone. Secret values (passwords, keys and tokens) print and log as `***` wherever they appear.

#### 7.25.1 Configuration reference

```yaml
server:
  public_url: https://tidepool.example.com
  http_listen: ":8080"
  metrics_listen: "127.0.0.1:9464"  # GET /metrics only; "off" serves no metrics
  ssh_listen: ":22"
  agent_listen: ":8443"        # the agent endpoints, with TLS Tidepool ends itself (§7.4.4)
  agent_url: ""                # https URL agents reach agent_listen at; empty is public_url's host on agent_listen's port
  mosh_udp_ports: "60000-61000"
  time_zone: UTC

users:
  uid_base: 10000
  preview:
    domain: preview.example.com
    tls_cert_file: ""          # wildcard cert; empty when TLS ends at a proxy
    tls_key_file: ""

storage:
  data_dir: /data
  object_storage:              # used by sync home mode and the S3 archive backend
    endpoint: ""               # http(s) URL without credentials, query or fragment
    bucket: ""
    prefix: tidepool
    region: ""
    access_key_id: ""
    secret_access_key: ""

archive:
  backend: s3                  # s3 | script | none
  script:
    path: ""

backup:
  snapshot_interval: 24h
  replication: true

opentofu:
  binary: tofu                 # or terraform
  state_encryption: true
  state_key_file: ""           # empty is <data_dir>/keys/tofu-state.key; or TIDEPOOL_TOFU_STATE_KEY
  cancel_grace: 2m             # how long a cancelled or timed-out call may finish writing its state (§7.3.2)

keys:
  kms:                         # wrap the keys in <data_dir>/keys with an external KMS (§8.7.3); none unless a provider is set
    provider: ""               # "" (plain key files) | aws | gcp | azure | vault
    aws: { key_id: "", region: "" }
    gcp: { key_name: "" }      # projects/.../locations/.../keyRings/.../cryptoKeys/...
    azure: { vault_url: "", key_name: "" }
    vault: { address: "", mount: transit, key_name: "" }
  rotation:                    # when each step of a key rotation is allowed (§8.7.4)
    ssh_ca: { publish: 1h, retire_after: 61m }    # retire_after at least 61m
    tls_ca: { publish: 1h, retire_after: 24h5m }  # retire_after at least 24h5m
    oidc: { publish: 2h, retire_after: 11m }      # publish at least 61m, retire_after at least 11m

connect:
  on_missing: prompt           # create | prompt | refuse
  on_stopped: create           # create | prompt | refuse

auth:                          # same keys and defaults as Logpond §7.14, without enabled
  bootstrap_admin: ""          # name or name:password (TIDEPOOL_AUTH_BOOTSTRAP_ADMIN)
  session:
    idle_timeout: 7d
    max_lifetime: 30d
    secure_cookie: auto        # auto | always | never
    secret: ""                 # generated when empty
  proxy:
    user_header: ""
    groups_header: ""
    admin_group: ""
    token_sign_in_window: 7d   # a proxy user's API tokens stop this long after their last proxy sign-in; off never
    # X-Forwarded-For, X-Forwarded-Proto and user_header are believed only when
    # trusted_proxies is set explicitly (not left at this default) and isn't empty.
    trusted_proxies: [127.0.0.0/8, "::1/128", 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, "fc00::/7"]

# notifications:               # email (SMTP) and webhooks (§7.32); keys defined by M12.1

defaults:                      # the global defaults block (§7.28)
  idle_timeout: 1h
  max_lifetime: 24h
  idle_action: stop
  lifetime_action: terminate
  warnings: [15m, 1m]
  activity_signals: [sessions, input, agent_load, previews]
  agent_load: { cpu_percent: 10, window: 5m, processes: [] }
  pause: { allowed: true, holds_lifetime: true, max: 24h, max_total: 7d }   # max_total: per lifetime and per month (§7.8)
  extend: { allowed: true, max_total: 24h }   # extending a lifetime (§7.7.2)
  recording: output
  sessions: { max_per_user: 20, max_duration: 24h, idle_disconnect: off }
  home: { mode: block, size: 20G, second_server: fresh, excludes: ["~/.cache", "node_modules"] }
  data: { size: 50G, mount_path: /workspace, expiry: 30d }
  snapshots: { schedule: off, keep: 7 }
  sync: { push_interval: 15m }
  network: { mode: private, direct_access: false, reachability: tunnel }
  previews: { access: owner_choice, rate_limit: { rps: 100, burst: 200 } }
  agent: { offline_grace: 6h, offline_action: stop }
  pool: { mode: off, size: 0, schedule: [], time_zone: "", region: "", max_age: 24h }   # §7.5
  retries: { attempts: 5, initial_backoff: 15s }
  jobs: { max_runtime: 2h, use_pool: false, attach_volumes: false }

quotas:
  concurrent_vms: { limit: 3, action: block }
  storage: { limit: 500G, action: block }
  vm_hours: { limit: unlimited }
  cost: { limit: unlimited }
  concurrent_jobs: { limit: 5, action: block }
  job_hours: { limit: unlimited }
  warn_at: 80%
  pool_budget_cents: off       # cents a month unclaimed warm pool servers may cost (§7.5)

host_defaults:                 # the defaults every host profile inherits (§7.35.2)
  enforcement: gateway_only
  login_mode: mapped
  sudo: false
  recording: output_input
  standing_access: true
  jit_max_duration: 8h
  approvers: [admins, label_approvers]
  approvals_required: 1
  breakglass: false
  grant_expiry: end            # end | continue

discovery:
  gone_grace: 24h              # how long a discovered host that disappeared stays before it is deregistered (§7.35.13)

reconcile:
  interval: 10m                # how often provider resources are compared with the servers (§7.1.4); at least 1m, or off

gateway:
  advertise_addr: ""           # host:port that GET /api/gateway and `tidepool ssh-config` give for the gateway (§7.11.2), a hostname or an IP address (IPv6 in brackets); empty is public_url's host and ssh_listen's port

permission_sets: []            # read-only sets that win over the database's (§7.26.4), such as:
# - name: viewer
#   description: Watch sessions
#   permissions: { server: [view_sessions, join_read] }

templates: []                  # read-only templates that win over the database's (§7.2, §7.28), such as:
# - name: go-dev
#   description: Go development
#   provider: docker
#   image: tidepool-go
#   regions: [local]
#   idle_timeout: 2h           # any key of the defaults block overrides it

providers: []                  # the providers templates name (§7.3), such as:
# - name: docker
#   type: script               # script | opentofu
#   script:
#     path: docker/provider.sh # relative to <data_dir>/providers
#     timeout: 10m             # unset or off is 10m
#   env: { DOCKER_HOST: "unix:///var/run/docker.sock" }  # values are secret
#   pass_env: [AWS_PROFILE]    # variables of the server's environment the script also gets
# - name: digitalocean
#   type: opentofu
#   module:                    # one of path and source (§7.3.2)
#     path: digitalocean       # a folder, relative to <data_dir>/providers
#     source: ""               # or a module source address OpenTofu fetches
#     timeout: 30m             # unset or off is 10m
#   env: { TF_VAR_do_token: "..." }
providers_allowed_env: []      # credential and endpoint variables providers in the database may set, such as [AWS_ACCESS_KEY_ID]

discovery_sources: []          # read-only discovery sources that win over the database's (§7.35.13), such as:
# - name: aws-legacy
#   provider: aws              # a provider whose script supports the discover mode (§7.3.1)
#   region: us-east-1          # optional; the region the provider lists
#   filter: { Role: legacy }   # instance tags to match: key and value, or "*" for any value
#   profile: legacy            # the host profile discovered hosts get (§7.35.2)
#   labels: { env: Environment, team: Team }  # host label: instance tag it is taken from
#   relay: { site: dc1 }       # optional relay selector (§7.35.12)
#   schedule: 1h               # an interval or a five-field cron expression; unset is 1h

retention:
  recordings: { archive_after: 7d, local: 30d, archive: 1y, disk_reserve: 5GB, floor: { local: off, archive: off } }  # templates and host profiles may override the three times (§7.16); the floor can't be undercut
  audit: 1y
  activity: 90d                # the activity feed (§7.24)
  offboarded_volumes: 30d
```

Providers, templates, secret stores and permission sets are managed in the admin UI and API and stored in the database; they can also be declared in YAML, in which case the YAML version wins and the UI shows it as read-only, following Logpond's config-wins rule (Logpond §7.4.2). For permission sets, `permission_sets` is a list of sets with a `name`, an optional `description` and a `permissions` document (§7.26.4); `TIDEPOOL_PERMISSION_SETS` takes the same list as JSON. A declared set's id is `config:` followed by its name in lower case. The API and CLI refuse to change or delete it (`409 config_managed`), a database set of the same name (without regard to case) is hidden behind it and its assignments get the declared permissions, and no new database set can take a declared name. The list reloads with SIGHUP: an assignment of a set the file no longer declares stays in the database but grants nothing until the set comes back, and can still be removed. A reload that adds, removes or changes a declared set ends the open event streams of the users it reaches (and of those reached by the database set of that name), and one that sets or unsets `auth.proxy.groups_header` ends those of users with proxy memberships. Templates follow the same rule (§7.2); a reload's result and log list warnings, such as a template name a declared permission set gives that no template has. Providers follow the same rule: they are declared in the file (`providers`, or `TIDEPOOL_PROVIDERS` as a JSON array), where they reload with SIGHUP, or managed in the admin pages, the API and the CLI (`tidepool providers create`, `edit` and `delete`) and stored in the `providers` table. A declared provider's id is `config:` followed by its name in lower case; the API refuses to change or delete it (`409 config_managed`), it hides a database provider of the same name (which can then only be deleted), and no new database provider can take its name. A database provider's name and type (`script` or `opentofu`) are set when it is made; its script or module must be in the scripts folder (§7.3.1, §7.3.2). Changing a hidden provider is refused with a message naming the declared provider and saying the hidden one can only be deleted. Deleting a database provider a template names is refused with `409 provider_in_use`, listing the templates; deleting it also deletes its stored state blobs, which are keyed by its id, so a provider made again with the same name starts with none. Every write is audited, with the names of the variables set, removed and cleared but never their values. A database provider can set only the variables the configuration file lists in `providers_allowed_env` (`TIDEPOOL_PROVIDERS_ALLOWED_ENV`, comma-separated; empty by default, so none), checked when it is saved and again at every call; removing a variable is always allowed. The list is meant for credential and endpoint names only, such as `AWS_ACCESS_KEY_ID` or `DOCKER_HOST`. Whatever it says, a database provider can't set a variable whose value a shell, loader, interpreter or tool a script runs reads as code, a program, flags or a place to load settings from, and the file can't list one. These are matched without regard to case: names ending in `_OPTS`, `_OPTIONS`, `_RSH`, `_COMMAND`, `ASKPASS`, `FLAGS`, `_CONFIG`, `_CONFIG_FILE`, `CONFIG_HOME`, `PATH`, `_HOME` or `DIR`; names starting with `BASH_`, `LD_`, `DYLD_`, `OPENSSL_`, `TF_` (but not `TF_VAR_` and `TF_TOKEN_`, OpenTofu's input variables and registry tokens), `CGO_`, `GO` (but not `GOOGLE_`), `ERL_`, `DOTNET_`, `CORECLR_`, `NPM_CONFIG_`, `PYTHON`, `PERL`, `RUBY`, `GEM_`, `GIT_`, `LUA_` or `PHP_INI_`; and `ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `IFS`, `GLOBIGNORE`, `PROMPT_COMMAND`, `CLASSPATH`, `CC`, `CXX`, `PAGER`, `MANPAGER`, `EDITOR`, `VISUAL`, `BROWSER`, `SHELL`, `LESSOPEN`, `LESSCLOSE`, `ZDOTDIR`, `KUBECONFIG`, `NODE_TLS_REJECT_UNAUTHORIZED`, `GLIBC_TUNABLES`, `XDG_DATA_DIRS`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and a few others, so only a declared provider can set a proxy. This list is best effort, not a guarantee, and an endpoint variable the file allows (such as `DOCKER_HOST` or `AWS_ENDPOINT_URL`) can still send a script's credentials to a server of the admin's choosing. A value can't contain a NUL character or be longer than 128 KiB. `pass_env` is for declared providers only. A database provider's `env` is stored encrypted with AES-256-GCM, bound to its id, under a key in `/data/keys/provider-env.key` that the server makes on its first start (mode 0600) and refuses to use if group or others can read it; a provider without variables stores none. The server refuses to start when the key file is missing but database providers have variables sealed with it, and names the file and how to recover; it makes a new key only when none are. A provider whose `env` can't be opened with the key still lists, without its variables, and can't be called; saving it replaces its `env` with what the save sets, audited as `env_reset`, and it can be deleted. Choosing another script or module for a database provider clears its variables' values, which must be entered again, so a value isn't handed to a script it wasn't meant for. A template's provider can be a declared or a database provider. A provider's name is 1-64 letters, digits, `.`, `_` and `-`, starting with a letter or digit, and unique without regard to case. Its `env` values are secret: they print and log as `***`, and the API, CLI and admin page never show them, only each variable's name and whether it has a value, and can set, replace or remove a variable. `env` and `pass_env` can't name `HOME`, `TMPDIR`, a `TIDEPOOL_` variable, the variables Tidepool sets for OpenTofu (§7.3.2: `PLUGIN_UNIX_SOCKET_DIR`, `TF_DATA_DIR`, `TF_PLUGIN_CACHE_DIR`, `TF_ENCRYPTION`, `TF_IN_AUTOMATION`, `TF_INPUT`, `TF_CLI_CONFIG_FILE` and `TF_HTTP_*`) or `TF_CLI_ARGS*`, for providers of either type.

Discovery sources (§7.35.13) follow the same rule. They are declared in the file (`discovery_sources`, or `TIDEPOOL_DISCOVERY_SOURCES` as a JSON array), where they reload with SIGHUP, or managed in the admin pages, the API and the CLI (`tidepool discovery-sources list`, `show`, `create`, `edit`, `delete` and `run`) and stored in the `discovery_sources` table. A declared source's id is `config:` followed by its name in lower case; the API refuses to change or delete it (`409 config_managed`), it hides a database source of the same name (which can then only be deleted), and no new database source can take its name. A declared source naming a provider or a host profile the configuration or the database doesn't have has that problem: it is logged at startup and in a reload's warnings, listed with the problem and not run. A source's name is 1-64 letters, digits, `.`, `_` and `-`, starting with a letter or digit, and unique without regard to case.

#### 7.25.2 Reloadable and non-reloadable

Everything except the listen addresses (`server.http_listen`, `server.metrics_listen`, `server.ssh_listen` and `server.agent_listen`), `server.agent_url` and, while `server.agent_url` is empty, `server.public_url` for the agent listener's certificate (§7.4.4), the data directory, the UDP port range and `keys.kms` reloads on `SIGHUP` or `POST /api/admin/reload`. Reloads never change running servers' templates (§7.28). A reload whose file or environment is invalid changes nothing and returns the errors. Otherwise it applies the reloadable changes, keeps the running value of the others, and reports which keys were applied and which need a restart.

### 7.26 Authentication and roles

#### 7.26.1 Web sign-in

Built-in users with argon2id passwords, server-side sessions, login rate limiting and proxy-header sign-in all follow Logpond §7.14, with its values: a 7-day sliding idle timeout and a 30-day absolute lifetime for sessions (requests to public routes, such as static files and the OIDC documents, don't slide it, so their responses never carry the session cookie), the same password length rules (12 characters at least, 1024 bytes at most), and the same rate limits. Passwords are hashed one at a time; when the hashing slot is busy, sign-in, accepting an invite and changing a password answer `429 rate_limited` with `Retry-After: 5` and a message that the server is busy. A user has at most 50 sessions; signing in again first drops the user's expired sessions, then ends the oldest. Changing a password ends the user's other sessions. Open event streams end with the session that opened them: signing out, changing the password, being disabled, a role change, the session being ended for the cap, and the session's absolute expiry each close them (a check every 5 minutes also catches a session that idled out).

- **Bootstrap admin.** When there is no enabled admin, `auth.bootstrap_admin` creates one at startup, or makes an existing user of that name an enabled admin again, ending its sessions and revoking its API tokens. A bare name gets a random temporary password, written once to the server log at startup (`auth: bootstrap admin ready with a temporary password`, field `temporary_password`); a `name:password` value uses that password. Either way the password must be changed at first sign-in, and until it is, the session can only read `/api/me` and change the password. With an enabled admin present, the setting is ignored and a line in the log says so.
- **Proxy-header sign-in** is used only when `auth.proxy.trusted_proxies` is set explicitly. A name the proxy sends for the first time gets a developer account straight away, with its UID and GID (§7.9.2); membership of `auth.proxy.admin_group` makes the user an admin for that request. Proxy users have no Tidepool password and sign out at the proxy. The proxy signs in to the built-in account linked to the name (§7.26.2), or else only to accounts it created: a name that belongs to an unlinked built-in (password) account, matched without regard to case as usernames are, is refused with `403 forbidden`, so a proxy can never sign in as the bootstrap admin or any other password user that hasn't been linked. A linked account signs in with its stored role (the admin group still applies per request) and is not held back by a pending temporary-password change, since the proxy never uses the temporary password; the change stays pending for the next password sign-in. A blank user header counts as absent. The invite pages (`GET /invite`, `POST /invite`, `POST /api/invites/accept`), static files, the sign-in page (`GET /login`) and paths no route matches (such as the browser's own `/favicon.ico`) never create a proxy account for a new name or refuse a built-in account's name, so a page load before accepting a link invite can't take the name; the invite pages keep the name for accepting the invite, and a new name gets `404` on an unmatched path, with no redirect to the sign-in page. Every other route, `/api/session` included, creates the account for a new name on its first request and refuses an unlinked built-in account's name as above. Behind a reverse proxy without `auth.proxy.trusted_proxies`, every client shares the proxy's address and so one sign-in rate limit; the server logs a warning, at most once an hour, when a request comes with `X-Forwarded-For` while `trusted_proxies` is unset.
- **Requests.** Every route needs a signed-in user except the health check, static files, the sign-in and invite pages and their API calls. State-changing requests from another origin are refused (`403 cross_origin`). JSON request bodies must be `application/json` and are size-limited.

#### 7.26.2 Users and keys

- **Invites.** Admins invite users by link, for the developer or admin role. A link is valid once, for 7 days by default and 30 days at most. Accepting an invite chooses a username and a password, assigns the user's UID and GID (§7.9.2) and signs the user in. An invite opened while signed in through the proxy applies the invite's role to that account (an admin invite makes it an admin; a developer invite never takes admin away) and marks the invite used; a new name gets its proxy account when it accepts, and a name that belongs to an unlinked built-in account is refused. An invite stops working when the admin who created it is disabled, and an admin or link invite also when its creator is no longer an admin.
- **Linking to the proxy.** An admin by stored role (not one through the proxy's admin group) can make a link invite for an enabled, built-in account that isn't linked yet and has no pending temporary password (its owner changes it first, `409 must_change_password`), on the user's admin page, the invites page or with `POST /api/invites`, `user_id` and `proxy_name`. The admin enters the proxy user name expected to accept it; it must sign into no other account. An account has at most one pending link invite: making one revokes the one before. The link, opened through the trusted auth proxy as that name (without regard to case), with the account's current password, links the account to the name, so later proxy sign-ins with it sign into the account (§7.26.1); the account keeps its password. The account's own state is checked first, then the password, like a sign-in to the account, and counts against the same rate limits; a wrong one answers `400 wrong_password` and is audited. Accepting it any other way is refused: without a trusted proxy or user header `403 proxy_required`, as another proxy name `403 proxy_name_mismatch`. A link invite never creates an account and never changes a role. Proxy names stay unique: a name that is already linked, belongs to a proxy-created account, or is another account's username can't be linked (`409 proxy_name_taken`), and an account linked or given a temporary password since refuses the invite (`409 proxy_linked`, `409 must_change_password`). The invite page names the expected proxy name only to that name, and says up front why a link or role invite won't work for the visitor (the account is disabled, linked or has a temporary password, the proxy name is taken or a built-in account's username, or isn't the one the invite is for), and the invites list marks such invites not usable with the reason. The `user.proxy_link` entry has the linked account, through the proxy, as its actor and names the inviting admin; the account's own Account page shows its proxy name, when it was linked and who made the invite. An admin unlinks an account on its page or with `DELETE /api/users/{id}/proxy-link`. Unlinking revokes the API tokens made through the proxy since the link was made (the account's, and those it made for others), each with a `token.revoke` entry, and the pending invites the account made through the proxy since then, each with an `invite.revoke` entry, all with the reason `proxy_unlink`; removes the account from the groups the proxy put it in; and ends the account's event streams opened through the proxy (proxy sign-ins keep no sessions). It also deletes the SSH keys the account added signed in through the proxy since then, each with an `ssh_key.delete` entry with the reason `proxy_unlink`, and closes their gateway connections and the account's others (§7.11.3); keys record how they were added (`session` or `proxy`, and `unknown` for keys added before this was recorded, which stay). Its password sessions, other API tokens and other keys stay, and the name is then a new name to the proxy. The other SSH keys added since the link was made are then listed on the user's admin page with a hint to review them, and an admin can remove any key there or with `DELETE /api/users/{id}/keys/{key_id}`. The bootstrap admin taking over an account (§7.26.1) also unlinks it, revokes what it made through the proxy for others as unlinking does, and removes its proxy group memberships. Pending link invites are revoked, each with an `invite.revoke` entry and a reason, when the account is linked, unlinked, disabled, its role changes or the bootstrap admin takes it over, so none comes back to life when the account is enabled again. Linking and unlinking are audited (`user.proxy_link`, `user.proxy_unlink`). Admins can list the pending invites (unused, unrevoked and unexpired, newest first, at most 500, each marked when it can't work now, with why) and revoke an unused invite. Accepting invites is rate-limited per client like sign-in, and an unknown invite counts as a failed attempt.
- **Created by an admin.** An admin can also create a user with a temporary password (`POST /api/users`), which the user must change at first sign-in.
- **Profile.** Users can set a display name (shown in the UI and used as `{{user.name}}`, falling back to the username) and an email address. Both are optional; without an email, email notices are skipped and `{{user.email}}` renders empty. Users also set their own home exclude patterns there (§7.9.5).
- **SSH keys.** Users upload SSH public keys in the Account page or with `tidepool keys add`; admins can read anyone's keys, but only the user adds or deletes them. Keys are used by the gateway, and written to servers only where direct SSH is allowed. Tidepool accepts one key in `authorized_keys` format without options: Ed25519, ECDSA, their security-key variants, or RSA of 2048 bits or more. A key belongs to one user only, and a user has at most 100 keys. Keys are shown with their SHA256 fingerprint.
- **Offboarding.** Disabling a user stops their servers, revokes their API tokens and SSH certificates (each gateway certificate belongs to one connection, so closing the user's gateway connections ends them), ends their sessions, and keeps their volumes for 30 days (default) before deleting them. An admin can extend or shorten that per user. Neither the last enabled admin nor the admin's own account can be disabled or demoted. Enabling a user again clears the deletion date.

#### 7.26.3 API tokens

Tokens have a scope (`read`, `vm_control` or `admin`, the last only for admins), may be limited to specific servers, and must have an expiry. Tokens are created in a browser session, like Logpond's.

- **Value.** `tp_` and 48 lowercase hex characters (24 random bytes), shown once in the answer that creates it. Only its SHA-256 is stored, with `tp_` and the next 8 characters kept to tell tokens apart. A token is sent as `Authorization: Bearer tp_...`; an unknown or expired token answers `401`, and a disabled user's token `403`. Token values never appear in logs or audit entries.
- **Scopes.** `read` allows `GET` and `HEAD` requests. `vm_control` adds the server actions that are marked for it (connect, pause, stop and the like, as server routes arrive). `admin` allows every request the user's role allows, and only a user whose stored role is admin can have one, so an admin through the proxy's admin group can't. A token never does more than its user's current role and permissions, and session-only routes refuse tokens (`403 session_required`): creating tokens, changing the password, the profile and SSH keys, and the admin's user, invite and token-creation routes. A request beyond the token's scope answers `403 insufficient_scope`. Revoking one of the user's own tokens (`DELETE /api/me/tokens/{id}`) is allowed with any scope, so a CLI can sign itself out.
- **Servers.** A token can be limited to at most 100 server ids, except an `admin` token. Server routes then refuse the others. An admin's reach over other users' servers and their activity needs a browser session or an `admin` token: an admin's `read` or `vm_control` token sees and acts on only the admin's own servers, as a developer's does.
- **Expiry.** Required, either as `expires_at` or as `expires_in_days` (1 to 365), and at most 365 days away. There is no default. Expired tokens are refused at once and deleted with the hourly cleanup.
- **Limits.** A user has at most 100 tokens (`409 too_many_tokens`). A token's last use is recorded, at most once a minute.
- **For other users.** An admin can list and revoke any user's tokens, and create a `read` or `vm_control` token (never `admin`) for another user in a browser session. Only an admin by stored role can, not one through the proxy's admin group. The value is shown once to that admin, the token is capped by the target user's role (not the admin's), and the audit entry names the admin as actor and the user as the token's owner. A user who must still change a temporary password gets no token (`409 must_change_password`).
- **Proxy users.** A user signed in through the auth proxy has no password Tidepool can check, so their tokens stop working when they haven't signed in through the proxy for `auth.proxy.token_sign_in_window` (7 days by default, `off` for never), and work again after the next proxy sign-in. Using a token doesn't count. The same window holds for the gateway: an account the proxy made can't connect with its SSH keys until it signs in through the proxy again (§7.11.3, audited as `gateway.refuse` with `proxy_sign_in_stale`). A refused request answers `401` saying the account must sign in through the proxy again, and the audit entry's reason is `proxy_sign_in_stale`; the token's open event streams end at the next check. The window also applies to every token made while signed in through the proxy, on a built-in account linked to a proxy identity (§7.26.2) too, with the proxy sign-ins of the user who made it: a token a linked admin made through the proxy for another user stops working when that admin hasn't signed in through the proxy within the window. Each token records how it was made (`created_via`, `session` or `proxy`), so the tokens the same account makes from a password session don't depend on proxy sign-ins. Unlinking revokes the tokens made through the proxy (§7.26.2).
- **Revocation.** Revoking a token ends its open event streams. Disabling a user revokes all their tokens, demoting an admin revokes their `admin` tokens, and either revokes the tokens that admin made for other users. The bootstrap admin taking over an existing account (§7.26.1) revokes that account's tokens. Each revoked token gets its own `token.revoke` audit entry with the reason.
- **Routes.** Every route has an access rule: open, any signed-in user, admins only, session only, the scope it needs, or a permission flag from §7.26.4. A route without a rule is refused for everyone (`403 forbidden`), and a test walks the router so that every route has one.
- **CLI.** The API commands (`tidepool tokens`, `groups` and `permission-sets`) take the server's URL from `--server` (`TIDEPOOL_SERVER`) and read the token from a file named by `--token-file` (`TIDEPOOL_TOKEN_FILE`, `-` for stdin), never from a flag or the environment, where it would leak into shell history and process listings. The token is read once per command and must not be empty, and the CLI warns when other users can read the file. It refuses `http://` URLs except to this machine (`localhost`, `127.0.0.1`, `::1`) and doesn't follow redirects, so the token only goes where `--server` says. `tidepool tokens list` and `tokens revoke` work on the user's own tokens, or another user's with `--user` (admins).

#### 7.26.4 Roles and permission sets

There are two roles: **developer** and **admin**. Admins can do everything. What developers can do, beyond using their own servers, comes from **permission sets** that admins define and assign to users or groups (§7.26.5), or that owners grant on servers:

- which templates a user can use;
- what an owner can grant when sharing a server (§7.17.1);
- connect, view sessions, join sessions (read-only or read-write), pause, stop, terminate, share, manage previews;
- which recordings a user can watch, search and export (§7.30);
- logins on registered hosts matching labels, with or without sudo (§7.35.5);
- approving access requests for hosts matching labels (§7.35.6);
- enrolling hosts, limited to certain profiles and labels (§7.35.1);
- break-glass (§7.35.7);
- port and agent forwarding (§7.11.4);
- host shell access on devcontainer servers (§7.20.3).

A permission set is a name (letters, digits, spaces, `.`, `_` and `-`, at most 64 characters), an optional description and a permissions document with these keys, each optional:

```yaml
templates: [go-dev, "*"]            # templates the user may use, by name; "*" is any
grantable: [viewer, user]           # sets an owner may grant when sharing; "*" is any
server: [connect, view_sessions, join_read, join_write, pause, stop, terminate, share, previews]
recordings: { watch: shared, search: shared, export: all }   # each "", shared or all
host_logins: [{ labels: { env: prod }, logins: [deploy], sudo: false }]
approve_access: [{ labels: { env: prod } }]
enroll_hosts: [{ profiles: [web], labels: { env: "*" } }]
break_glass: false
port_forwarding: false
agent_forwarding: false
host_shell: false
```

Label values match exactly, or any value with `"*"`; a host must have every label of an entry. Lists hold at most 100 entries. A user's permissions are the union of every set assigned to them and to their groups; admins have every permission. Nothing in a set grants admin powers. Server actions in a set assigned to a user or group apply to every server the user can reach; sets granted on one server by its owner come with sharing (§7.17.1). Three editable sets are created with the database, assigned to no one: `viewer` (view sessions and join read-only), `user` (connect) and `co-owner` (connect, pause, stop, share, manage previews). With no set, a developer can use no template. Sets can also be declared in the configuration file (§7.25.1), where they win.

Admins manage sets with `/api/admin/permission-sets` and `tidepool permission-sets list`, `show`, `create`, `edit`, `delete`, `grant` and `revoke` (`grant` and `revoke` take `--user` or `--group`; `create` and `edit` read the document from a YAML or JSON file with `--permissions-file`). A name is unique without regard to case (`409 name_taken`). A database set hidden by a declared one can't be assigned (`409 config_managed`); assign the declared set instead. Deleting a set removes its assignments. `permission-sets revoke` also takes the id of a declared set the file no longer lists, to remove its assignments. Changing or deleting a set, and assigning or unassigning one, ends the open event streams of the users it reaches. `GET /api/me/access` shows a user their groups, sets and effective permissions, and `GET /api/users/{id}/access` shows an admin anyone's.

**Template references.** A set stored in the database refers to templates by id, so renaming a template doesn't change who can use it. The API, CLI and UI take template names (or ids) and resolve them to ids when a set is written; a name no template has is refused with `400`. Responses show both: a set's and an access response's `templates` list each template's id and current name. A set declared in the configuration file refers to templates by name, resolved when permissions are worked out, so it follows template creates, renames and deletes; a declared name no template has matches nothing and is logged as a warning at startup, on reload (in the reload's result) and after a template is created, renamed or deleted. A name resolves to the declared template, not a database template it hides. When a declared name starts matching a template, or matches another one than before (a template created or renamed to it, or a declared template gone so the database template it hid takes the name), the set now grants that template: this is logged and recorded as `permission_set.template_match` by `system`. Template names in database sets from before templates existed are removed when upgrading (migration 0006), as no template had an id to point to; `"*"` stays, and each changed set gets a `permission_set.update` audit entry by `system`.

#### 7.26.5 Groups

Admins create groups and add users to them. A group can also be linked to a group name from the auth proxy's header: proxy sign-ins then keep that group's membership in step with the proxy, as Logpond does for its admin group. Groups are assigned permission sets and quotas (§7.21.1), and owners can share servers with them (§7.17.1).

- **Names.** A group's name is unique without regard to case (`409 name_taken`) and a proxy group links to one group only (`409 proxy_group_taken`). A proxy group name has no commas or surrounding spaces, as the header is a comma-separated list.
- **Members.** A membership is `local` (added by an admin) or `proxy` (from the header). On every request signed in through the proxy, with `auth.proxy.groups_header` set, the user's `proxy` memberships are made to match the linked groups named in the header: missing ones are added and others removed, in one `group.proxy_sync` audit entry. A missing or empty header means no groups. Local memberships are never touched by the proxy, and adding a user who is already a proxy member makes the membership local. Linking a group to another proxy group, or unlinking it, drops its proxy members. While `auth.proxy.groups_header` is unset, nothing keeps proxy memberships up to date, so they grant nothing and aren't listed or counted; they stay in the database and count again once the header is set.
- **Changes.** Adding or removing a member, and changing a user's memberships through the proxy, ends that user's open event streams; deleting a group or changing its sets ends its members'. Admins use `/api/admin/groups` and `tidepool groups list`, `show`, `create`, `edit`, `delete`, `add-member`, `remove-member` and `link-proxy` (`link-proxy GROUP NAME`, or `--unlink`). Groups aren't paginated; there are few.

### 7.27 Audit log

Every write request, every lifecycle change, every session start and end, every join, every pause, every preview change and every sign-in is recorded, with the actor (a user, a token, an agent, or `system` for automatic actions such as idle stops and pool recycling), the client address, the request ID, the target, a before/after diff with secrets dropped, and the result. The audit log's storage, aggregation of failures, admin query UI and CSV export follow Logpond §7.15. Entries are kept for 1 year (default).

A handler records its entry in the same database transaction as the change, so the two commit or roll back together. A middleware records every write request (any method but `GET`, `HEAD` and `OPTIONS`) that matched a route and that its handler didn't record itself, named by the handler or by its route pattern, and every write request that failed (status 400 or above). Failures are merged per actor (or client address), request, action, target, status and error code within a minute into one entry with a repeat count. Each source (an authenticated actor, or the client address of an anonymous request, an IPv6 address counted by its /64) may write 20 failure entries a minute, anonymous sources together 80, and all sources together 120, so authenticated actors always have room; the rest are counted in an `audit.failures_suppressed` entry a minute, which lists the ten sources held back most (actor, address, action and count), and suppressed or dropped failures are also logged. Keys that name secrets (passwords, passphrases, secrets, hashes, credentials, private and API keys, access keys, session IDs, cookies, authorization, one-time codes and tokens, matched in any case and in camelCase) are dropped from details at any depth, whatever the Go type of the values. Details over 8 KiB have their values shortened, keeping every changed key under `before` and `after`, and are replaced by their key names only when that isn't enough.

**Search.** The audit log is searched with a port of Logpond's search language (Logpond §7.3.2), also available to later features: `field:value` (text ignores ASCII case), quoted values, `*` and `?` wildcards with `\*`, `\?` and `\\` for literals, `field:*` for set, value lists `field:(a, b)`, comparisons `field:>400` and ranges `field:[400 TO 499]` on number fields, `@path:value` into the entry's details, free-text words and phrases (matched in the action, actor name, target name and details), `AND` (or a space), `OR`, `NOT` or `-`, and parentheses. The audit fields are `who` (or `actor`), `actor_id`, `actor_kind`, `token`, `action`, `result` (or `outcome`; `failed` means `failure`), `target`, `target_type`, `target_id`, `ip`, `request_id`, `request`, `status` and `code`. An `@` starts a path only at the start of a term, so `who:vera@example.com` is one value. A bare `@path` value that is a plain decimal number compares as a number; a quoted one is always text. A negation also matches entries that lack the field, so `-status:409` includes entries without a status. Unlike Logpond, which turns a value wildcard other than a trailing `*` into a substring match with the wildcards dropped, Tidepool matches the whole value against the pattern, with `?` as one character. A query is at most 2 KiB, holds at most 200 comparisons and nests at most 32 deep; one that doesn't parse is refused with the column of the problem. Queries compile to parameterized SQL. A time range (`from`, `to`) and cursor pagination apply as everywhere (§13.1).

**Export.** CSV only, with the same query and range: at most 100,000 rows, newest first, one export at a time server-wide, read and streamed in batches of 1,000, with cells a spreadsheet would read as a formula prefixed with `'`. An export that stops at the limit with entries left ends with a row whose first cell is `# export stopped at 100000 rows`. Each export records an `audit.export` entry with its query and range. Exports aren't bound by the request timeout; each batch has 30 seconds to reach the client.

**Purge.** Retention deletes entries older than `retention.audit` hourly, in batches. An admin can also delete matching entries early (for example to honour an erasure request): the purge takes a query or a time range (never the whole log at once), an explicit confirmation and a reason. A dry run returns how many entries match; the real purge must send that count as `expected_count`, and is refused with `409` when a different number matches. It deletes in batches that keep going when the client goes away, and records an `audit.purge` entry with who asked, the query, the range, the reason and how many entries matched. Purges never delete successful `audit.purge` entries; only retention removes them. A purge refused before it runs is recorded as `audit.purge_denied`. A purge that fails part way answers with how many entries it deleted and records a failed `audit.purge` entry saying so.

### 7.28 Templates: versioning and defaults

- **Versions.** Every change an admin publishes makes a new template version. Servers keep the version they were created with until they are recreated.
- **Applying policy.** The publish dialog has an option, off by default, to apply the new version's **policy** fields (lifecycle, pause, extend, sessions, recording, previews, agent offline, connect) to running servers. Infra and storage fields always wait for a recreate.
- **Pools.** Warm pool servers on an older version are replaced (§7.5).
- **Global defaults.** One `defaults` block (§7.25.1) that every template inherits and overrides field by field. There is no inheritance between templates.
- **What a version stores.** A version stores only the fields the admin set (its spec); lists replace the default list. A spec is stored one way: durations and sizes as Tidepool writes them (`120m` is `2h`), the lists whose order means nothing (`warnings`, `activity_signals`, `agent_load.processes`, `home.excludes`) sorted, and the setup script's line endings as LF; `regions` keep their order, as the first is the default. The template in effect is the defaults with the spec applied, worked out whenever it is read, so a change to the defaults block reaches every template without a new version. A server keeps the settings it was created with, the merged result recorded when it is created, except `sudo`, which each start reads from the current version (§7.9.2).
- **Publishing.** Versions never change. Publishing a spec equal to the current one makes no version and answers `200`; a new version answers `201` with the fields that changed, in value or in being set or inherited, and which of them are policy. A publish can name the version it was made from (`base_version`); when another version has been published since, it answers `409 version_conflict`, so a page opened earlier can't undo it. Each publish records the `apply_policy_to_running` choice; applying it to running servers comes with servers. Every create, rename, publish and delete is in the audit log (`template.create`, `template.rename`, `template.publish`, `template.delete`), with a setup script as its size and SHA-256 rather than its content; logs and the configuration's redacted view show a declared template's script the same way.
- **Drafts.** Unpublished changes live only in the editor, which counts them from the published version, also after a save that failed, and warns before leaving the page with any.
- **What developers see.** `GET /api/templates`, `GET /api/templates/{id}` and `tidepool templates show` give anyone who isn't using the admin routes a summary: the name, description, provider, image, size, arch and regions, and the timers (idle timeout and action, lifetime and action, warnings) with the settings that move them (activity signals, agent load, pause, extend, session limits, agent offline). They leave out the setup script, the publisher and the problems. Admins get the full view only from `/api/admin/templates`; an admin's `read` token on `/api/templates` gets the summary.
- **Values that reach providers.** Fields an admin sets in the browser reach providers and servers, so they are kept to safe shapes: `image` and `size` are provider identifiers of at most 256 letters, digits and `. _ : / @ + = -`, starting with a letter or digit, without `..`; `data.mount_path` is a clean absolute path of at most 256 letters, digits and `. _ / @ + = -`; `agent_load.processes` has at most 100 entries of 1-256 characters without control characters; `home.excludes` has at most 100 exclude patterns as §7.9.5 checks them; `provider_options` has at most 32 names of letters, digits and `_` with values of 1-256 characters without control characters or leading and trailing spaces; `snapshots.schedule` is `off`, a macro such as `@daily`, or a five-field cron expression; `snapshots.keep` is 1 to 1000; `home_seed.snapshot` and `data_seed.snapshot` are Tidepool snapshot ids (26 of `a-z` and `2-7`), never a provider's id, and the provider call uses the provider id Tidepool recorded for that snapshot; and the setup script has no control characters other than tab and line endings. Provisioning must still pass these values to providers as arguments or structured data (JSON, OpenTofu variables), and the setup script as a file, never through `sh -c` or unquoted in cloud-init.

### 7.29 Snapshots, cloning and volume expiry

- **Snapshots.** Snapshots are of block volumes: a `block` home and any data volume. Users take snapshots of their own volumes on demand, and admins of anyone's (`POST /api/volumes/{id}/snapshots`, `tidepool volumes snapshot`, a Snapshot button on the volumes page and the server's storage card). Snapshots use the provider's `snapshot-create` mode (§7.3), labelled with the installation and the snapshot (`tidepool.snapshot`), and the call names the resource `snapshot:<id>`. Taking one answers at once with the snapshot `creating`, and a job takes it; it is `available` once the provider answers, and it is posted to the owner's feed. A failure the provider answered drops it, with a line in the feed; one whose answer never came is kept as `lost`, since the provider may have taken it, and is deleted like any other. A volume takes one snapshot at a time, and a volume being made, changed or deleted, a `lost` volume, and a `snapshot_copy` home take none.
- **Sync home snapshots.** A `sync` home (§7.9.5) has snapshots too (`source` `sync` in the API, where volume snapshots are `volume`). Users take one of their own home on demand, and admins of anyone's (`POST /api/me/home/snapshots`, `POST /api/users/{id}/home/snapshots`, `tidepool home snapshot [--user]`, a Snapshot button on the server's sync home card, the volumes page and the Account page), once a push stored something, one at a time, and not while the home is being restored. A user keeps at most 20 on-demand snapshots of the home (409 beyond that, saying to delete one), the snapshot pool and the home together hold at most twice the home's object limit (§7.9.5; 409 beyond that, counting the home's measured objects and the keys presigned for upload that haven't expired, and checked again against what is listed when the snapshot is copied, which drops a snapshot that would go past it), and on-demand snapshots and restores of a home are limited to 10 an hour together (429 `rate_limited`, with `Retry-After`; the schedule isn't limited). The control server copies it with its own keys, never through an agent: it reads the home's manifest, leaves out the excluded entries (§7.9.5), copies the blobs the user's snapshot pool lacks (server-side copies, so the content never passes through it), then writes the snapshot's manifest. Each user's snapshots share one pool under `<prefix>/home-snapshots/<user id>/`: a `blobs/<sha256>` object per distinct file content and a `manifests/<snapshot id>.json` per snapshot, so a file kept in many snapshots is stored once. No presigned URL is ever issued for it except a `snapshot_copy` reader's reads of its own owner's pool (§7.9.5), so a user can never read another user's snapshots. A copy, and the listing of the pool after it that the storage quota counts, that fails is tried again by its job before the snapshot is available; on its last attempt, or at once for a home whose manifest is gone, the snapshot is dropped with a line in the feed. A pool whose listing failed is listed again by the sync sweep, every minute, unless a job holds it then. A pool listed past twice the counted object limit is never counted short: it counts as that many objects of its largest size, which refuses new snapshots, and is listed again until it is back under. A home listed past its counted object limit fails a snapshot of it, saying so. Deleting a sync snapshot deletes the manifests of snapshots that are gone or being deleted, then the pool's blobs no remaining manifest names, and no blob while any remaining manifest can't be read; then its record. That listing has no limit, so a pool past it can always shrink. Its size is that of the distinct blobs it names as object storage lists them, never the sizes in the manifest, which the agent writes. The schedule (below) applies to sync homes too: once a run for each home whose owner has a server of a template with a schedule, with that template's `snapshots.keep` among the home's scheduled snapshots, and a home with nothing pushed is skipped.
- **Sync home restore.** A sync snapshot restores only into its own home, replacing it in place (`POST /api/snapshots/{id}/restore-home`, `tidepool snapshots restore --sync-home`, a Restore button on the volumes page that asks first); a volume restore of it is refused with 409. It is refused (409) while a server that isn't terminated holds the home's write lease, saying to stop or terminate it first so it pushes what it changed (or, for a stopped server with changes it couldn't push, to start it so it pushes them, or to ask an admin to force its terminate), while a server of the owner with a sync home is starting, and while the home is being restored. First an on-demand snapshot of the home as it is is taken, noted "before restore of <id>", so the restore can be undone; it counts like any on-demand snapshot, and the storage quota is checked for both at once, at the snapshot's stored size. It is taken whatever the home's last measurement found, as that may have failed; its job drops it when the home has no manifest. The home's last 5 such snapshots are kept, and older ones are pruned, except one being restored. Creates and starts of the owner's sync home servers are refused while it runs. A job takes the snapshot first, copies the snapshot's blobs the home lacks from the pool, writes its manifest as the home's, deletes the home's blobs it no longer names and measures the home, with a line in the owner's feed (`home.restored`, or `home.restore_fail`). Once the manifest is written the restore is done: old blobs it couldn't delete are a warning in that line, as the next push deletes them. The restore counts as the home's last push, and the server that pushed before it stays named (§7.9.5). The job retries until it succeeds, ending itself after 3 attempts; a snapshot first that can't be taken then fails the restore and leaves the home unchanged. A restore whose job is gone anyway, as one the queue failed after its worker stopped, is ended by the sweep that runs at startup and after such failures: the snapshot first is dropped while it is still being taken, and the home stops restoring with a `home.restore_fail` line. A restore whose running job is cancelled is ended the same way as soon as its attempt returns. Volume restores retry and are swept the same way. Audited as `snapshot.restore` with the snapshot first's id. A snapshot being restored can't be deleted or pruned.
- **Schedule.** A template's `snapshots.schedule` (off by default; a macro such as `@daily` or a five-field cron expression, in UTC) takes a snapshot of every home and data volume attached to its servers that aren't terminated or failed, as of the template version each server was created with. A run missed while the control server was down is taken once when it is back, and a volume newly attached waits for the schedule's next time. When a scheduled snapshot succeeds, the volume's oldest scheduled snapshots past `snapshots.keep` (default 7) are deleted, except one a volume is being made from, which a later run deletes; on-demand snapshots are kept until the owner or an admin deletes them. A scheduled snapshot the storage quota refuses is skipped, with a line in the owner's feed.
- **Storage.** Snapshots count toward the owner's storage quota (§7.21.1) at the size the provider reports (`size_bytes`, §7.3), or the source volume's size when it reports none, and taking one checks the quota at the source volume's size. Snapshots outlive their volumes, and accrue no cost in the ledger. A sync home's snapshots count as the measured size of the user's snapshot pool, as each file is stored once, and one being taken counts at the home's measured size on its own until it is copied; taking one checks the quota at the home's measured size.
- **Restore.** A snapshot restores into a new volume (`POST /api/snapshots/{id}/restore`, `tidepool snapshots restore`, the volumes page) through `volume-from-snapshot`, in the snapshot's provider and region, owned by the snapshot's owner: a data volume for a server name, which the next server of that name gets, or the owner's home there. The name, or the home, must not already have a volume, and the size is at least the snapshot's source size. The storage quota is checked. A restored data volume no server holds expires as an unattached one does, the global `data.expiry` after it is made. A snapshot that stops being available before its volume is made, as one being deleted, drops a restore and fails a create for good. A create that would use a home being restored is refused until it is made, as is one while the unattached home is being changed. A token limited to servers can't restore. Restoring a home is also how a user seeds a home volume (§7.9.2.1).
- **Cloning.** A create can restore a new data volume from one of the creator's own snapshots of a data volume (`data_snapshot` on `POST /api/vms`, `tidepool create --data-snapshot`, a picker on the new-server form), in the create's provider and region; a server name that already has a data volume refuses it. Data volumes shared with the user (§7.17) are a seam until sharing arrives.
- **Seeding.** A template's `data_seed.snapshot` names an admin's snapshot of a data volume (never of a home), by its Tidepool id, that every new data volume of the template is restored from, for example a prebuilt repo with its dependencies. A create in another provider or region than the snapshot's is refused with 400, naming the snapshot's provider and region, as is one whose snapshot isn't an admin's, is of a home volume, isn't available, or is gone.
- **Ids.** Provider volume, snapshot and instance ids never come from a template or a request: Tidepool sends a provider only ids from its own volume, snapshot and server rows, after checking the snapshot or volume belongs to the caller (or is the template's admin seed), is on the same provider and region, is the right kind, and, for a volume, isn't attached elsewhere.
- **Deleting.** A volume that isn't attached, home or data, is deleted by its owner or an admin (`DELETE /api/volumes/{id}`, `tidepool volumes destroy` typing the volume's name or `--confirm`, a Delete button on the volumes page that asks first), and so is a `lost` one, which deletes whatever the provider made of it. It is marked `deleting`, which frees its home or server name for a new volume, and a job deletes it through `volume-delete` and then its record, retrying until it succeeds (§7.34.2). Its snapshots are kept. A snapshot is deleted the same way (`DELETE /api/snapshots/{id}`, `tidepool snapshots delete`, asking first unless `--force`), except one being taken or that a volume is being made from. A provider that can't delete leaves the volume or snapshot with an error; a volume whose home or server name a new volume took meanwhile is left `lost`. Such a volume still exists at the provider, so it counts toward storage even when `lost`, and it has no expiry: it isn't warned of or deleted again until a server takes it. Each is audited (`volume.delete` with its reason: `user`, `expiry` or `copy`, `snapshot.create`, `snapshot.delete`, `snapshot.restore`, `snapshot.fail`). A token limited to servers can't delete volumes.
- **Expiry.** Each template sets data volume expiry, `data.expiry`: by default a data volume that has been unattached for 30 days is deleted, with warnings to the owner 7 days and 1 day before, in the owner's feed and the audit log (`volume.expiry_warn`). A volume is never deleted before its 1-day warning has had a full day: one whose warning came late, as after the control server was down, or whose expiry is less than a day away, is warned then and kept a day from the warning. An unattached data volume without an expiry, as one from before expiry existed, gets the global `data.expiry` from its detach, but at least 7 days, so its owner gets both warnings. The expiry is set when the volume is detached, from the template of the server it was detached from; attaching it clears it, and the volumes page shows it. Home volumes are only deleted explicitly, by the user or an admin, or by offboarding (§7.26.2).

### 7.30 Recording search, access and export

#### 7.30.1 Search

Recordings can be searched by metadata (user, server, template, time, duration, session kind), by text that appeared in the terminal output, and by commands, when the template captured input. Each recording is indexed when its session ends.

#### 7.30.2 Access

Who can watch, search and export which recordings is part of the permission sets (§7.26.4).

#### 7.30.3 Export

- **Download** a recording as a `.cast` file.
- **Signed export bundle.** A recording with its metadata and the related audit events, plus a manifest of checksums signed by the installation's key, for audits.

#### 7.30.4 Legal hold

Admins can place recordings under legal hold, which exempts them from every retention deletion (§7.16) until the hold is lifted. Holds are audited.

### 7.31 Non-interactive jobs

A job creates a server, runs one command, streams its output, and terminates the server when the command exits.

- **Start.** `tidepool run --template ci -- make test`, or `POST /api/jobs` (§13.9).
- **Output** is recorded and searchable like a session (§7.15, §7.30).
- **Artifacts.** Files under a path given at start are collected into the archive backend when the job ends.
- **Timeout.** The template's max job runtime (default 2 hours). A job past it is killed and its server terminated.
- **Keep on failure.** An option keeps the server running after a failed command, under the template's normal idle rules, for debugging.
- **Environment.** Templates decide whether jobs claim from the warm pool and whether the user's volumes attach. Jobs claiming from the warm pool come with jobs; the pool itself (§7.5) serves creates only.
- **Quotas.** Jobs have their own quotas: concurrent jobs (default 5) and job hours (§7.21).

### 7.32 Integrations

- **Webhooks.** Signed (HMAC-SHA256 over the body, with a timestamp header) event deliveries for lifecycle, session, quota and pause events, and for host enrollment and deregistration, access requests, approvals, denials, grants, expiries and break-glass, with retries.
- **Slack and Discord.** Built-in message formats for termination warnings, quota alerts and failures, sent to their incoming webhooks.
- **Email.** SMTP for the same notices.
- **Prometheus.** `GET /metrics` (§13.14, on `server.metrics_listen`) with servers by state and template, sessions by kind, provisioning step durations, pool levels, provider errors, recording bytes and cost estimates.

### 7.33 State storage and backups

#### 7.33.1 One database

All control state lives in one SQLite database at `/data/tidepool.db`.

- **The database file.** It runs in WAL mode with foreign keys on and `synchronous=FULL`, so a commit survives a power loss. The control server writes through a single connection, so its own writers queue instead of failing on a locked database, and reads through a small read-only pool beside it. A new file is created with mode `0600`.
- **Schema.** The schema is a series of numbered SQL migrations embedded in the binary. Startup applies the ones the database lacks, in order, each in a transaction, and refuses to start when the database has a migration newer than the binary knows (it was used by a newer release) or one that doesn't match the binary's, saying what to do.
- **OpenTofu state.** Tidepool implements the OpenTofu `http` state backend (§13.12): `GET` reads a server's state, `POST` writes it, `DELETE` removes it, and `LOCK`/`UNLOCK` take and release its lock, answering `423` or `409` with the holder when it is already locked. State and locks are rows of `provider_state` (kind `tofu`), keyed by the provider's id and the server. The backend listens on a loopback port of its own (`127.0.0.1`, chosen when a run starts and closed when the last run ends, so nothing listens between runs), not on the HTTP server's address. It takes at most 32 connections at once, reads and writes each request within a minute, closes an idle connection after 30 seconds, and closes the connection after a `401` or `404`. Other local users of the host can reach that port, so each module run gets a random user name and password of its own, valid for that server's state only and only while the run lasts, compared in constant time; they reach OpenTofu only through the `TF_HTTP_*` environment variables, never in arguments, files or logs. When a run ends, its credentials go and any lock it left on its state is released; at startup, every lock is released, since no run outlives the server. A state is at most 64 MiB.
- **State encryption.** OpenTofu's client-side state encryption is on by default (`opentofu.state_encryption`): Tidepool gives OpenTofu a `pbkdf2` key provider holding its key and an `aes_gcm` method through `TF_ENCRYPTION`, enforced, so a state is never written in plain text, and the backend also refuses a plain state from a run that should encrypt. A state written before encryption was turned on is read once in plain text and written back encrypted; with encryption turned off, encrypted states can still be read and are written back in plain text. The key comes from `TIDEPOOL_TOFU_STATE_KEY` (32 bytes, base64), or from `opentofu.state_key_file` (`/data/keys/tofu-state.key` unless set), which the server makes on its first start with encryption on, mode 0600 and synced to disk, as it makes `provider-env.key` (§7.25.1), and refuses to use if group or others can read it. The server refuses to start when the key file is missing but the database holds encrypted states (a state whose top-level JSON has `encrypted_data`) or sealed `tofu-inputs` rows, and names the file and how to recover. The key is never stored in the database. Tidepool also keeps each server's last module inputs (kind `tofu-inputs`), sealed with a key derived from the state key when there is one, for `start`, `stop`, `status` and `list`.
- **Script state.** The state blobs of §7.3.1 are rows in the database.

> **⚖ Trade-off.** Keeping the state encryption key out of the database means a database backup alone cannot decrypt OpenTofu state, which is the point, but also that restoring needs the key file too. The backup documentation (§15.7) says so plainly. We accept a second item to back up in exchange for state that stays encrypted wherever the database goes.

Recordings are the only state outside the database (§7.16).

#### 7.33.2 Backups

- **Snapshots** of the database to the archive backend on a schedule (default daily).
- **Continuous replication** of the database to S3-compatible storage, in the manner of Litestream, so a restore loses at most the last moments of writes.

### 7.34 Failure handling

#### 7.34.1 Retries

Provider calls and bootstrap steps that fail for transient reasons are retried with exponential backoff: by default 5 attempts, counting the first, with waits starting at 15 seconds and doubling (about 4 minutes in total). Templates can change the limit, to at most 20 attempts, and the first wait (`retries.attempts`, `retries.initial_backoff`); the server's create, start and stop jobs use the template's settings, and a bootstrap step waits at most 10 minutes between attempts. Terminate and cleanup jobs retry until they succeed. After the last attempt the server is `failed`, the error is shown on its page and in the feed, and a notice is sent (§7.22).

#### 7.34.2 Cleanup

Cleanup work (destroying a failed server's instance, detaching volumes, deleting expired volumes and snapshots) runs as durable jobs that retry until they succeed. A cleanup job that keeps failing raises an admin alert and appears on the "Needs attention" page.

Every server that becomes `failed`, whether its create, start, stop or bootstrap failed or it ran past its bootstrap deadline (§7.4.1, audited as `vm.fail` by the system with the reason `bootstrap_deadline` and the error), gets a cleanup job (`vm.cleanup`) that destroys its instance: the one it records and any other the provider's `list` finds with its labels. It waits while another job of the server is active, without using up its attempts or becoming stuck, as a terminate does, and does nothing once the server is no longer `failed`, as one being terminated, whose terminate destroys the instance instead. It deletes the server's provider state and revokes its agent's certificates, and forgets the instance and addresses; the row stays `failed` with its error, so a user still sees why it failed and terminates it to remove it. The destroy is audited as `vm.cleanup` by the system with the reason `failed`, the instances (none when the server failed before it had one) and the error, and the server's progress log and the feed say plainly that the instance was destroyed because the server failed. The cleanup destroys the instance only, never volumes or snapshots: those (M8) outlive a failed instance, and their own cleanups are separate jobs.

A job that retries until it succeeds (terminate, `vm.cleanup` and `reconcile.destroy`) and has failed 5 attempts in a row, or failed for good, is **stuck**: it is listed under "Stuck cleanups" on the "Needs attention" page (§14.6) and in `GET /api/admin/needs-attention` (§13.8), with its kind, server or instance, attempts, last error and next try, and raises one admin feed alert (`job.stuck`) each time it becomes stuck. Pending stuck jobs keep retrying on their backoff. **Retry now** runs one at once (a failed one starts again from its first attempt), audited as `job.retry`; it is refused for a running job and for one that is no longer stuck.

The job queue (§9) keeps these jobs in the database. A job that retries until it succeeds waits at most 15 minutes between attempts. An attempt that runs longer than its kind's timeout (30 minutes by default) is cancelled and counts as failed, and a kind can be capped to a number of jobs at once. A job whose worker stops mid-attempt (the control server crashed or was killed) is picked up again once its lease expires: the cut-short attempt counts, a job cut short on its last attempt is failed, and a job that retries until it succeeds waits its backoff first. The job counts such attempts in a row. On a graceful shutdown, running jobs get 4 seconds to finish, then are cancelled and get 4 seconds more before the server stops without them, so the queue drains within the server's 8-second shutdown (§15.6); a job interrupted this way runs again at the next start without using up an attempt. The error a job shows is the handler's message only when the handler marks it safe to show, cut to 4 KiB, and otherwise a generic message, with the details in the server log; job payloads hold ids, not secrets. Succeeded and cancelled jobs are deleted 30 days after they finish. Failed jobs are kept until an admin retries or dismisses them, and a dismissed job is deleted 30 days after it was dismissed. Jobs carry the id of the server they are for, without a foreign key: when the lifecycle removes a server it cancels the server's pending jobs, and its cleanup jobs still run.

#### 7.34.3 Orphans

Reconciliation (§7.1.4) lists orphan resources and orphan rows on the "Needs attention" page. An admin **adopts** an orphan resource (creating a row for it, under an owner and template they pick) or **destroys** it, and **removes** or **re-links** an orphan row. Nothing is destroyed automatically. Each action is audited (`vm.adopt`, `needs_attention.destroy`, `vm.remove`, `vm.relink`).

- **Adopt** takes an owner (an enabled user, by username), a template that uses the instance's provider, a name free for the owner, and a region the template allows (its first when left out). The row is `bootstrapping` for a running instance and `stopped` for a stopped one. It keeps the id of the instance's `tidepool.vm` label when no row has that id, so the label still names it; before it does, every join token and agent certificate issued for that id is revoked, and the SSH host keys pinned for it are forgotten (§7.11.7), so an agent from another instance (one a restored database remembers, say) can't take the server over, and its own agent has to join afresh: an adopted running server stays `bootstrapping` until it does (a stop and start gives it a new join token, §7.4.4). When the label names a terminated server, the row gets a new id; when it names a server that isn't terminated, the instance is that server's (an extra one) and can't be adopted, only destroyed. An instance without an id can't be adopted.
- **Destroy** runs as a durable job (`reconcile.destroy`) that calls the provider's `destroy` and then `status`, retrying until the provider reports the instance gone; the item shows that the destroy is under way and its last failure, and leaves the list when the job succeeds. It needs the instance's id: an entry the provider lists without one (a create that never reported it) has no Destroy, and leaves the list once the provider lists it with an id or not at all. An instance a server records is never destroyed: Destroy refuses one, and the job checks again just before it calls the provider, holding the resource adopting and re-linking also hold, and gives up for good, leaving the instance, if it was adopted or re-linked meanwhile. Adopting or re-linking an instance whose destroy is under way is refused. Destroy, adopt and re-link each check the other in the transaction that records them, and those run one at a time, so two admins acting at once can't both succeed. An instance labelled for a live server is destroyed by instance id alone, so the live server's provider state is never touched. The call carries the region of the server the label names only when that server is of the instance's own provider, since anyone who can tag the instance can set its label; otherwise it carries none, and a provider whose `destroy` needs a region finds the instance by its id.
- **Remove** marks the row `terminated` without calling the provider, with an error that says why (refused when the row records another instance than the one the item named, as it was re-linked meanwhile), cancels its pending jobs, revokes its agent's certificates and deletes its provider state. A start already running for it isn't cancelled: its provider call finishes, and its result is dropped, as the server is terminated.
- **Re-link** points the row at an orphan resource of the same provider (its instance id), clearing the addresses until the provider or agent reports them again; both items leave the list.

Provider state follows the instance. A resource's state is kept under the server it was made for, so an instance labelled for server X has its state, if any, under X's resource. When adopting gives a new id, or re-linking points a server at an instance labelled for another id, the server's resource takes that state, replacing its own (which was its old instance's), with both resources locked so no provider call runs meanwhile. A record sealed for its resource's key (OpenTofu's last inputs, §7.3.2) is sealed again for the server's key in the same transaction. An instance labelled for a server that isn't terminated is refused instead, as its state is that server's. An instance without a label, or labelled for the server itself, moves no state.

#### 7.34.4 Provider outages

When a provider is degraded (§7.3.4), its templates show a banner, creates on them are refused or queued (the user chooses in the UI; the CLI queues with `--queue`), and idle and lifetime actions for its servers wait until the provider recovers, so that no server is left half-stopped or half-terminated. The warning notices say the action is delayed.

Every job that would call a degraded provider waits, without using up its attempts: users' own creates, starts, stops and terminates, idle, lifetime and quota stops, offline checks and cleanups. Idle and lifetime actions that come due while the provider is degraded don't start: the timers check them again once it recovers, so a pause set meanwhile holds them, and a pause in force holds a timer that was already due until the pause ends (§7.8). A job is checked before it runs and holds nothing while it waits, so the probe (§7.3.4) is never blocked behind it; a job that finds its provider degraded mid-way, as a call fails it, waits the same way. A waiting job is checked again every 5 minutes, writes "waiting for the provider ... to recover before ..." to its server's progress log once and is audited once as `vm.wait` by the system, with the provider and the job, and shows as `waiting_for_provider` in the server's API (§13.2), a "waiting for provider" badge in the UI, and in `tidepool info` and `tidepool list`. User actions are accepted and queued as usual. When the provider recovers, its waiting jobs run at once, in the order they were made. As health is kept in memory, jobs left waiting run at the next start, and once a minute any job waiting for a provider that isn't degraded is run, as one that began to wait just as its provider recovered. The waiting create released as the probe (§7.3.4), audited as `vm.probe`, is the one probed least recently, so creates take turns. One whose call fails waits again without using up an attempt for its template's `retries.attempts` probe tries; after that its failed probes count as any attempt does, so a create that can never succeed, as with a bad image, ends `failed` with its error and its cleanup runs, and the next waiting create becomes the probe. One that never runs, as it was cancelled, is replaced by the next waiting create, and one still waiting two minutes later is released again. The probe tries are kept in memory, so they start again after a restart. A create on a degraded provider's template is refused with `409 provider_degraded` unless it asks to be queued (`queue: true` in `POST /api/vms`, `--queue` in `tidepool create`, or the queue box on the new-server form, which shows when the picked template's provider is degraded). Degraded providers are listed at the top of the "Needs attention" page and in its API (`degraded_providers`).

> **⚖ Trade-off.** Health is the provider's, not a server's: one server's calls that keep failing, as with a request the provider script rejects for that server alone, mark the whole provider degraded and make every server's jobs on it wait until a probe succeeds. A script has no way to say a failure is the request's fault (§7.3.4), so Tidepool can't tell the two apart. We accept this, as provider scripts are third-party code the operator chose, and the probe recovers the provider within a minute of its next successful call.

### 7.35 Registered hosts

Tidepool also gives audited SSH access to long-lived servers it did not create: **registered hosts**. They use the same gateway, SSH CA, agent, recording, live join, permission sets, groups and audit log as ephemeral servers. What differs is who owns the machine. Tidepool never creates or destroys a registered host, so providers, idle and lifetime timers, pausing, warm pools, volumes, home seeding, and server and cost quotas do not apply to them.

#### 7.35.1 Enrollment

- **With the agent (default).** An admin, or a user with the enroll-hosts permission (§7.26.4), creates a host join token in the UI or with `tidepool hosts enroll-token`, choosing the host profile (§7.35.2) and initial labels (§7.35.8), within the profiles and labels their permission allows. On the host, `tidepool agent enroll --token ...` (or the one-line install script the UI shows) exchanges the token for an mTLS certificate (§7.4.4), opens the tunnel (§7.6.2), and configures sshd to trust Tidepool's SSH CA, keeping the CA's published keys in step during a rotation from its plan and refresh streams as a server's agent does (§8.7.4). The host then reports activity and records direct sessions like an ephemeral server's agent, and reports its sshd host keys, which Tidepool pins (§7.11.7). An admin can mark an agent-enrolled host as a relay for agentless hosts (§7.35.12).
- **Agentless.** For hosts where installing software is not allowed, an admin adds Tidepool's SSH CA public key to the host's `TrustedUserCAKeys` (or, for a host that can't trust the CA, has its profile inject credentials, §7.19.5) and registers the host's address and profile in the UI, pasting the host's SSH host key or a `known_hosts` line for it, or leaving the key to be accepted on first connection (§7.11.7). During an SSH CA rotation the admin adds the next key, which the keys page and `tidepool keys list` show, to the host's `TrustedUserCAKeys` before activating it; until then the host refuses the gateway (§8.7.4). The gateway connects to the address directly, so the control server must be able to reach it, or through a relay: an agent-enrolled host an admin marked as a relay, chosen by the label selector on the host or on its profile (§7.35.12), which reaches hosts in private networks the control server can't. Cloud instances can also be registered as agentless hosts automatically by discovery sources (§7.35.13). Agentless hosts have no tunnel, no host-side recording, no account creation and no enforcement by Tidepool: only sessions through the gateway are recorded, and the host's other ways in are the operator's to close.

> **⚖ Trade-off.** An agentless host is only as audited as the operator makes it: Tidepool records what goes through the gateway, but cannot stop or see logins that bypass it. We offer agentless mode anyway because some hosts cannot run extra software, and gateway-recorded access to them is better than none. The hosts list marks agentless hosts, so nobody mistakes them for enforced ones.

Host join tokens are valid once, for 15 minutes, like a server's (§7.4.4).

#### 7.35.2 Host profiles

A host profile is the registered-host counterpart of a template: admin-defined, versioned like templates (§7.28), with a `host_defaults` block (§7.25.1) every profile inherits from. Each host uses one profile. A profile holds:

| Field                  | Values                                                                   | Default                         |
| ---------------------- | ------------------------------------------------------------------------ | ------------------------------- |
| Enforcement            | `gateway_only`, `direct_allowed`                                         | `gateway_only`                  |
| Login mode             | `mapped`, `created`, `both`                                              | `mapped`                        |
| Sudo for created accounts | allowed or not                                                        | not allowed                     |
| Recording policy       | `off`, `output`, `output_input` (§7.15.1)                                | `output_input`                  |
| Standing access        | allowed, or JIT required for every session                               | allowed                         |
| JIT max duration       | duration                                                                 | 8h                              |
| Approvers              | admins, label approvers, or both                                         | both                            |
| Approvals required     | 1 or 2 distinct approvers                                                | 1                               |
| Break-glass            | allowed or not                                                           | not allowed                     |
| Grant expiry in session| `end` (warn at 5m and 1m, then end the session) or `continue` (block only new sessions) | `end`           |
| Session limits         | max session duration, idle-session disconnect (§7.11.6)                  | as global defaults              |
| Previews               | access policy and rate limit (§7.18)                                     | as global defaults              |
| Secrets                | secret refs fetched onto the host (§7.19)                                | none                            |
| Injected credentials   | agentless hosts only: for each mapped login, a secret ref (§7.19) holding a private key or a password, which the gateway uses to log in instead of a certificate (§7.19.5) | none (off)                      |
| Relay selector         | agentless hosts only: labels that choose the relay agent that reaches the host (§7.35.12); a host's own selector wins | none (direct)                   |
| Recording retention    | archive after, delete local copy after, delete from archive after (§7.16) | the global `retention.recordings` |
| Jobs                   | whether jobs may run on hosts with this profile, max job runtime         | as global defaults              |

Publishing a new profile version applies to the profile's hosts at once, because there is nothing to recreate. Changing a host's profile is an audited admin action.

#### 7.35.3 Logins and accounts

- **Mapped logins.** Permission sets grant existing account names (for example `deploy` or `ubuntu`) on hosts matching labels. The gateway signs a 1-hour certificate (§7.11.3) whose principal is exactly the granted login.
- **Created accounts.** The agent creates each user's own account on first login, with the user's stable UID and GID (§7.9.2). Homes on registered hosts are local to the host; they are not seeded or synced.
- **Sudo.** For created accounts, the profile says whether sudo is possible, and each grant (standing or JIT) says whether this user gets it. The agent manages a sudoers drop-in for the accounts it created, adding and removing entries as grants start and end.

Agentless hosts support mapped logins only. For an agentless host whose profile injects credentials, the gateway logs in to a mapped login with the secret the profile maps to it instead of a certificate (§7.19.5); the principal rules, grants and audit are unchanged.

#### 7.35.4 Enforcement

- **`gateway_only`.** At enrollment the agent turns off password authentication and authorized-keys authentication in sshd, leaving only certificates signed by Tidepool's CA, so the gateway is the only way in.
- **`direct_allowed`.** Users can also SSH to the host directly with certificates from `tidepool ssh-config` (signed for their granted logins); the agent records those sessions, best effort (§7.6.5).

#### 7.35.5 Standing access

Permission sets (§7.26.4) can grant logins on hosts matching labels, with or without sudo, to users and groups. A profile can turn standing access off, so that every session needs a just-in-time grant.

#### 7.35.6 Just-in-time access requests

- **Request.** A user asks for a login on one host, or on all hosts matching a label set, for a duration up to the profile's maximum, with a reason, and with sudo if they need it and the profile allows it. Requests are made in the UI, with `tidepool access request`, or through the API.
- **Approvers.** Each profile chooses who can approve: admins, users whose permission sets let them approve for labels the hosts match, or both. Requests are routed to every eligible approver (§7.22). A request whose hosts use several profiles needs each profile's approvals.
- **Approvals.** Each profile requires 1 or 2 distinct approvals. Requesters can never approve their own request. Approvers can also deny, with a reason, and requesters can cancel.
- **Grant.** Approval creates a grant from approval time until the requested duration ends. When it expires, the profile decides whether open sessions are warned at 5 minutes and 1 minute and then ended, or continue while new sessions are refused.
- **Audit.** Requests, approvals, denials, cancellations, grants and expiries are audited and sent as events (§7.32).

#### 7.35.7 Break-glass

A profile can allow break-glass. A user with the break-glass permission then grants themselves access at once, without approval, with a reason and a duration up to the profile's maximum. Admins are alerted immediately on every configured channel. Each break-glass grant opens a review that an admin must complete (noting whether the use was justified); open reviews appear on the "Needs attention" page (§14.6) until done.

> **⚖ Trade-off.** Break-glass lets one person reach a host with no second pair of eyes. We allow it, off by default and per profile, because an incident at 3am cannot wait for an approver, and make it loud instead of quiet: immediate alerts, a full recording, and a review that stays open until an admin closes it.

#### 7.35.8 Labels

A host's labels come from four places:

- **Enrollment:** labels carried by the join token.
- **The UI and API:** admins edit any host's labels; enrollers edit labels within their permission's scope.
- **The agent:** facts about the host, such as its OS, architecture and hostname, which are read-only in the UI and updated by the agent.
- **Discovery:** for a discovered host (§7.35.13), the labels its source maps from the instance's tags, which each discovery run sets and which are read-only in the UI.

Access, approvals and enrollment scopes all match on labels.

#### 7.35.9 What applies to registered hosts

| Applies                                                                                        | Does not apply |
| ---------------------------------------------------------------------------------------------- | -------------- |
| Gateway SSH and scp/sftp (§7.11), mosh through the gateway (§7.13), the web terminal (§7.14)   | Providers, templates and the spawn flow |
| Recording, live view, approved joins, silent admin watching (§7.15-§7.17)                       | Idle and lifetime timers, pausing |
| Recording search, access, export, legal hold (§7.30)                                           | Warm pools |
| HTTP previews and CLI TCP forwarding (§7.18)                                                   | Home and data volumes, snapshots, seeding |
| Secrets fetched onto the host (§7.19), with agent enrollment                                   | Server, storage and cost quotas |
| Jobs: a recorded command on one host or on every host matching labels (§7.31), without creating or terminating anything | |
| Audit log, notifications, webhooks, metrics                                                    | |

#### 7.35.10 Health

Agent-enrolled hosts report heartbeats. A host whose agent stops reporting is shown as unreachable on the hosts list; Tidepool never stops or changes a registered host because of it. Agentless hosts are checked by the gateway with a connection attempt on a schedule, through their relay when they have one, and shown as reachable or not. A host whose host key doesn't match shows as "key changed" and is not connected to (§7.11.7). A host whose relay is down, or that has a relay selector no healthy relay matches, is unreachable, and says why.

#### 7.35.11 Deregistration

An admin (or an enroller within scope) deregisters a host. Deregistering a relay host leaves the hosts assigned to it unreachable until another relay matches them (§7.35.12). Tidepool revokes the agent's certificate, ends open sessions, and revokes grants on the host. If the agent is reachable, it removes Tidepool's CA trust and sshd changes, the sudoers drop-in, and the accounts it created; their homes are kept unless the admin chooses to remove them. The host's recordings and audit history are kept under normal retention.

#### 7.35.12 Relays

An admin can mark an agent-enrolled host as a **relay** (an audited action, `host.relay_enable` and `host.relay_disable`). A relay lets the gateway reach agentless hosts in private networks the control server can't reach.

- **Choosing a relay.** An agentless host has a **relay selector**, a set of labels, on the host itself or on its profile (§7.35.2); the host's own wins. The relay is a relay host whose labels (§7.35.8) include every label of the selector, as permission sets match labels (§7.26.4). Without a selector, the gateway connects directly. When several relays match, the gateway uses the healthy one that comes first by name, and the next if its connection fails.
- **How it works.** The gateway asks the relay agent, over the relay's tunnel (§7.6.2), to open a TCP connection to the agentless host's address and port, and runs its SSH connection to the host through it. The SSH session is still end to end between the gateway and the host, so the relay sees only encrypted traffic and the host's key is verified as always (§7.11.7).
- **Not an open proxy.** The relay forwards only to the addresses of the agentless hosts that select it, as the control server tells it. A request for any other address or port is refused, and the relay takes requests only from the control server over its tunnel. Only SSH connections are relayed: mosh (UDP) and previews are not offered for a relayed host.
- **Recording** stays on the gateway and is unchanged: a relayed session is recorded as any gateway session is.
- **Health.** The hosts list shows each relayed host's relay and the relay's health (§7.35.10). A host whose relay is down, or that no healthy relay matches, is unreachable and says why. Unmarking a relay, deregistering it or changing its labels so that it no longer matches leaves its hosts unreachable until another relay matches them; the UI lists the hosts affected before it applies the change.
- **Audit.** Marking and unmarking a relay, and changing a host's or a profile's relay selector, are audited, naming the hosts they affect.

#### 7.35.13 Discovery

An admin defines **discovery sources** that find cloud instances and register them as agentless hosts. Each source has:

| Field          | Meaning                                                                                       |
| -------------- | --------------------------------------------------------------------------------------------- |
| Provider       | A provider (§7.3) whose script supports the `discover` mode. OpenTofu module providers don't support it. |
| Tag filter     | The instance tags to match, each a key and a value or `*` for any value.                      |
| Host profile   | The profile (§7.35.2) discovered hosts get.                                                   |
| Label mapping  | Which host label comes from which instance tag, such as `env` from the tag `Environment`.     |
| Relay selector | Optional. The selector discovered hosts get, to reach instances through a relay (§7.35.12).   |
| Schedule       | How often to run: an interval or a five-field cron expression (default `1h`).                 |

- **Calling the provider.** Each run calls the provider's `discover` mode (§7.3.1) with the source's filter and region, as a durable job (§7.34.2). The result's `instances` each hold `instance_id`, `name`, `addresses` (`public` and `private` lists), `tags` and, where the cloud offers it, `host_keys` (public keys in `authorized_keys` form). Tidepool applies the tag filter again to what it gets back. A run that fails changes nothing, so a failed run never removes hosts.
- **Registering.** Tidepool registers each matching instance as an agentless host of the source's profile, with the labels its mapping produces (and its relay selector), using the private address if there is one and the public one otherwise. The host is named after the instance's name, or its id when it has none, and a name another host already has gets the first 6 characters of the instance id added. A source never takes over a host it didn't register: an instance whose address another host already has is skipped and reported in the run. Later runs update the address and the mapped labels.
- **Host keys.** A discovered host follows the host key rules (§7.11.7): the key the provider reports is pinned, and without one the first key the host presents waits for an admin to accept it. A key the provider later reports that differs is a mismatch like any other, and an admin accepts it.
- **Gone hosts.** An instance a successful run no longer finds is marked gone: the host is unreachable and shown as gone, and deregistered (§7.35.11) once `discovery.gone_grace` (§7.25.1, default 24 hours) has passed. An instance that comes back within the grace is registered as it was.
- **Deleting a source** keeps the hosts it registered, which become ordinary agentless hosts.
- **Audit.** Every run (`discovery.run`, with the counts found, added, updated and removed and any error), every host it adds (`discovery.add`) and every host marked gone or deregistered (`discovery.gone`, `discovery.remove`) is audited, by `system`. Admins see each source's last run and a "Run now" button, and runs that fail count against the provider's health (§7.3.4).

Sources are managed in the admin pages (§14.11), the API (§13.13) and the CLI, or declared in the configuration file, where they win (§7.25.1).

> **⚖ Trade-off.** Labels decide who can reach a host (§7.35.8), and labels mapped from cloud tags mean anyone who can tag an instance in the cloud account can move it between access scopes. We allow it, and register discovered hosts automatically, because keeping a fleet that changes hourly in step by hand is the work discovery is for. Admins limit the risk with the tag filter, the profile (which can require just-in-time access) and by mapping only labels that don't widen access, and every addition is audited.

## 8. Non-functional requirements

### 8.1 Performance

| Metric                                         | Target                                                                    |
| ---------------------------------------------- | ------------------------------------------------------------------------- |
| Keystroke latency added by gateway + recording | < 5ms p99 over a direct connection on the same network                    |
| Provisioning time (cold create, pool claim)    | Best effort in v1: measured per step and template, shown in the UI and in `/metrics`, no target |

### 8.2 Scale

One control server must handle the v1 scale target with the budgets above: up to about 25 users, about 50 servers and about 50 concurrent sessions, including recording, live views and the activity feed.

### 8.3 Durability and data integrity

- The database uses SQLite transactions; reconciliation (§7.1.4) repairs the database's view of providers after a crash.
- Recordings are appended as sessions run, so a crash loses at most the unflushed tail of a recording.
- Agents buffer recordings and activity while the control server is unreachable (§7.6.6).
- Backups and replication are in §7.33.2.

### 8.4 Control server outages

When the control server is down, servers keep running. Gateway, mosh and web terminal sessions drop; direct sessions continue; agents apply their offline policy (§7.6.6); and Tidepool reconciles state when it restarts. Idle and lifetime actions that came due while it was down run after the restart, with their normal warnings first.

### 8.5 Operability

- Structured JSON logs to stdout.
- `GET /healthz` (§13.14) and `GET /metrics` (§7.32, §13.14), the latter on its own address.
- No external service required to start, other than the providers and archive backend it is configured with.

### 8.6 Compatibility

- The control server container is built for `linux/amd64` and `linux/arm64`.
- The agent runs on Linux `amd64` and `arm64`. Templates declare their architecture.
- Recordings are standard asciicast v2, playable by asciinema without Tidepool.

### 8.7 Security model

#### 8.7.1 Identities and credentials

| Credential                         | Issued to         | Lifetime                         | Purpose                                     |
| ---------------------------------- | ----------------- | -------------------------------- | ------------------------------------------- |
| User password (argon2id)           | Users             | Until changed                    | Web sign-in (§7.26.1)                       |
| Web session                        | Users             | 7d idle, 30d absolute            | Web UI                                       |
| API token                          | Users             | Required expiry; scoped          | CLI and API (§7.26.3)                       |
| User SSH key                       | Users             | Until removed                    | Gateway auth; direct SSH where allowed      |
| Gateway SSH host key               | Gateway           | Long-lived, in `/data/keys`      | Users verify the gateway (`gateway-host.key`, Ed25519, §7.11.1) |
| Internal SSH CA                    | Control server    | Until rotated, in `/data/keys`   | Signs gateway-to-server certificates; rotatable (§8.7.4) |
| Internal TLS CA                    | Control server    | 10-year root, until rotated, in `/data/keys` | Signs agent certificates and the agent listener's, and the agent binaries (§7.6.4) |
| OIDC signing key                   | Control server    | Until rotated, in `/data/keys`   | Signs OIDC identity tokens (§7.19.3); rotatable (§8.7.4) |
| Gateway-to-server SSH certificate  | Gateway           | 1 hour, one connection           | Gateway logs in to the server's sshd (§7.11.3) |
| Join token                         | New server        | One use, 15 minutes              | Agent's first contact (§7.4.4)              |
| Host join token                    | Registered host   | One use, 15 minutes              | Host enrollment (§7.35.1)                   |
| Agent mTLS certificate             | Agent             | 24 hours, renewed at half-life   | Agent identity, tunnel                      |
| OIDC identity token                | Agent             | 10 minutes                       | Secret store access (§7.19.3)               |
| OpenTofu state key                 | Control server    | Long-lived, outside the database | State encryption (§7.33.1)                  |
| OpenTofu state credentials         | One module run    | The run                          | The run's own state, on loopback (§7.33.1)  |
| Pinned SSH host keys               | Servers and hosts | Until changed or accepted        | The gateway verifies the machine it connects to (§7.11.7) |
| Injected login credential          | Agentless host login | One login, in memory only     | Gateway login to a host that can't trust the CA (§7.19.5) |

#### 8.7.2 Threat model

- **A leaked join token** can be used once, within 15 minutes, and only to join as the server it was issued for.
- **The TLS CA's key signs agent binaries** as well as certificates. What it signs for a binary is the SHA-256 of `tidepool-agent-binary-v1`, a NUL, the architecture, a NUL, the version, a NUL and the binary's SHA-256: its first byte can't start the DER of a certificate or any other X.509 structure, so no binary signature can pass for one of those, nor the other way round. Whoever holds the key could sign a binary that agents install, as they could already issue certificates agents trust. A signature names no expiry: any binary the key signed in the past stays installable whenever a control server names its version, which is how downgrades work, until a rotation retires the key and agents stop trusting its root (§8.7.4).
- **A compromised server** holds its own agent certificate, its users' homes and data, and its secrets. It cannot reach other servers through Tidepool, cannot sign SSH certificates, and its certificate is revoked when it is terminated. Its agent paths are rate-limited per agent, so a loop of tunnel opens or renewals can't turn into unbounded database writes (§7.4.4, §7.6.2).
- **A user with root on a server** can defeat direct-session recording and read anything on that server, including other users' homes on a shared server. Gateway recordings are unaffected (§7.6.5). Templates that must contain this turn off direct access and sharing.
- **A compromised control server** can reach every server and every provider credential, but not secret values, except those of stores with a stored credential (§7.19.4) and the credentials of host profiles that inject them (§7.19.5), which it can fetch for the logins they map.
- **A copied disk or backup of `/data/keys`**, when `keys.kms` is set (§8.7.3), holds only wrapped keys that can't be used without access to the KMS key.
- **A leaked database backup** does not include the OpenTofu state key (§7.33.1) or the provider env key, so it holds database providers' variable names and values, and users' home credentials, only encrypted (§7.25.1, §7.9.6.1); passwords are argon2id hashes, and API tokens are stored hashed.
- **Public previews** expose a server port to anyone with the link, limited by rate limits; templates can forbid them (§7.18.2).
- **Non-isolated OrbStack machines** can read the Mac's filesystem (§7.9.6).
- **Agentless hosts** are audited only for sessions through the gateway; other ways in are the operator's to close (§7.35.1).
- **A machine that presents the wrong SSH host key** is refused and reported; the gateway never presents a certificate or a credential to it (§7.11.7). Keys accepted on first use, or reported by an agent, are trusted as first seen.
- **A compromised relay** can drop or delay connections and see which agentless hosts the gateway connects to, but cannot read or alter the SSH sessions, which are end to end, or forward to an address the control server did not assign to it (§7.35.12).
- **Discovered hosts** take their labels from cloud tags, so whoever can tag instances in the cloud account can affect who reaches them (§7.35.13).
- **Standing grants** on registered hosts are a standing risk if a user's account is compromised; profiles can require just-in-time access for every session (§7.35.5).
- **Break-glass** bypasses approval; it is alerted, recorded and reviewed (§7.35.7).
- **A compromised registered host** can see what its users do on it, but holds only its own agent certificate; gateway certificates are signed per login and expire after 1 hour.
- **The control server's Docker socket**, when the Docker provider uses it, is root on the control server (§7.3.5); privileged Docker servers are root on their host.
- **Silent admin watching** is invisible to the session owner but always audited (§7.17.2).

#### 8.7.3 External KMS for keys

By default the keys in `/data/keys` are plain files (mode 0600). An operator can set `keys.kms` (§7.25.1) to wrap them with an external key management service, so that a copied disk or backup holds no usable keys. The supported services are AWS KMS, GCP KMS, Azure Key Vault and Vault Transit.

- **Which keys.** The provider env key (§7.25.1), the OpenTofu state key (§7.33.1), the SSH CA, the TLS CA, the OIDC signing key and the gateway host key. `TIDEPOOL_TOFU_STATE_KEY` is still read from the environment and is not wrapped.
- **On disk.** Each key file holds only the wrapped key, with the service and the KMS key it was wrapped under. The server unwraps the keys at startup and keeps them in memory only. Keys it creates later, such as on a first start, are written wrapped.
- **Access.** The server reaches the service with the credentials its environment gives it (an instance role, workload identity, `VAULT_TOKEN` or the service's usual variables); `keys.kms` names the key and the service, never a credential. The server refuses to start, naming the file, when `keys.kms` is set and a key file is still plain, when a file is wrapped and `keys.kms` isn't set or names another KMS key, or when the service can't be reached after retrying for a minute.
- **Commands.** `tidepool keys wrap` wraps the existing key files in place and `tidepool keys unwrap` writes them back as plain files. Both read the configuration, run with the server stopped, and need access to the service. Moving to another KMS key is an unwrap followed by a wrap.
- **Restore.** Restoring wrapped keys needs access to the same KMS key, in place of the key files being present untouched (§15.7). Losing the KMS key loses the wrapped keys.

#### 8.7.4 Key rotation

The SSH CA, the TLS CA and the OIDC signing key can each be replaced while the control server runs and servers stay connected. The gateway host key isn't rotated, since every user's `known_hosts` names it.

- **Steps.** An admin takes each of a rotation's three steps, from the keys admin page (`/admin/keys`), the API (`POST /api/admin/keys/{name}/rotate`, `activate` and `retire`, §13.8) or the CLI (`tidepool keys rotate`, `keys activate` and `keys retire-old`, with `ssh-ca`, `tls-ca` or `oidc`). **Rotate** publishes a next key. **Activate** moves signing to it, and is refused (`409 too_early`, naming the time) until the key's publish period has passed. **Retire** stops trusting the old key, and is refused until the retire delay after the activation has passed. `GET /api/admin/keys`, `tidepool keys list` and the page show every generation with its state and times, and when its next step is allowed. One rotation of a key runs at a time; another is refused with `409 rotation_in_progress`. A next key can be cancelled before it signs (`DELETE /api/admin/keys/{name}/next`, `tidepool keys rotate --cancel`, or the page), which deletes it. Each step and cancelling are audited (`pki_key.rotate`, `pki_key.activate`, `pki_key.retire`, `pki_key.cancel`), naming the key and the fingerprints. The page asks for confirmation before each step.
- **States.** Each key has one row per generation in `pki_keys` (§10.1), in one of four states. Rotate makes a new key in **next** state and publishes it beside the one in use: servers and agents trust it, but nothing is signed with it yet. Activate makes it **active**, signing everything new, and the key it replaces **retiring**: still trusted, signing nothing. Retire makes that one **retired**: no longer trusted, and its file in `/data/keys` is deleted, while its row stays as a record. The rows record when each step is allowed, so a restart in the middle changes nothing. The original key keeps its file name (`ssh-ca.key`, `tls-ca.key`, `oidc-signing.key`); later ones are `<name>.<generation>.key`, such as `ssh-ca.2.key`, and are checked against their fingerprints at startup like the first (§9).
- **Periods.** `keys.rotation` (§7.25.1) sets each key's publish period and retire delay. A rotation records the times from the settings when its step is taken: rotate records when activate is allowed, and activate when retire is. The configuration refuses a retire delay shorter than the longest anything the old key issued stays valid, so a key can't be retired while something it signed is still in use.

| Key        | Publish period (default, minimum) | Retire delay (default, minimum) | Why |
| ---------- | --------------------------------- | ------------------------------- | --- |
| SSH CA     | 1 hour, none                      | 1 hour 1 minute                 | Gateway certificates live 1 hour, valid from 1 minute before signing (§7.11.3). |
| TLS CA     | 1 hour, none                      | 24 hours 5 minutes              | Agent certificates live 24 hours, valid from 5 minutes before issue (§7.4.4). |
| OIDC key   | 2 hours, 1 hour 1 minute          | 11 minutes                      | Secret stores cache the JWKS for an hour; tokens live 10 minutes, and a minute covers clock skew (§7.19.3). |

- **SSH CA.** `/etc/ssh/tidepool_user_ca.pub`, which sshd's `TrustedUserCAKeys` names (§7.11.3), holds every published key, next, active and retiring, one per line; sshd reads it at each login, so no reload is needed. The agent writes it from the bootstrap plan (`ssh_ca_keys`, §13.12) each time its tunnel opens, whether or not it bootstraps, and when the keys change the control server tells every connected agent to read its plan again (a `refresh` stream on its tunnel, §7.6.2), so running servers trust a new key within seconds of its publication. The gateway signs with the active key.
- **TLS CA.** The CA bundle, the active root first and then the next or retiring one, is what user-data writes to `/etc/tidepool/ca.pem` (§7.4.2), what the join and renew answers carry (`ca`, §13.12), and what the bootstrap plan carries (`ca_bundle`). The agent saves the bundle it gets over a verified connection in its state directory, with the SHA-256 of its CA file at that moment, and from then on trusts the saved bundle alone, so a retired root stops being trusted, and a leaked retired key can't impersonate the listener or sign a binary, even though `ca.pem` still names it. The CA file, which the agent reads again for each connection as it does the join token, counts again only once it differs from the one recorded, as a start's fresh user-data writes it, so that user-data counts at once; the next bundle saved records it in turn. A refresh makes connected agents fetch it within seconds; the rest get it with their next join, renewal or plan. The agent listener verifies client certificates against every published root. The active CA issues agent certificates. The listener's own certificate stays issued by the retiring CA until it is retired, and is then made again by the new one, so an agent that holds only certificates of the old CA can still connect, while any agent that holds a certificate of the new CA got the new bundle in the same answer. The agent binaries are signed by the same CA as the listener's certificate, so the retiring one until it is retired, when they are signed again by the new one (§7.6.4). An agent accepts a binary signed by any root it trusts, and the cloud-init install script tries each certificate in `ca.pem`, so an agent from before rotation existed, which trusts only its CA file's single root, can still verify and upgrade until the retirement. Agents must run a version that supports key rotation to keep connecting after a TLS CA is retired: an older one trusts only the retired root, and needs a stop and start, as a stopped server does.
- **OIDC key.** The JWKS lists the next, active and retiring keys (§7.19.3), and tokens are signed by the active key. A secret store that fetched the JWKS before a key was published learns it within the hour its cache lasts, which the publish period covers.
- **Registered hosts.** A host's agent (§7.35.1) keeps the SSH CA's published keys in step as a server's does, from its plan and a refresh. An agentless host trusts the SSH CA from its own `TrustedUserCAKeys`, which only an admin changes: while an SSH CA key is next, the keys page and `tidepool keys list` show its public key (`public_key` in the API) to add to those hosts, and activating it, or an immediate rotation, warns that agentless hosts refuse the gateway until an admin adds it (`warning` in the API's answer, the CLI's output and the page's confirmation and note). Hosts can't be counted yet, so the warning is given whether or not any exist.
- **Stopped servers.** Retiring a key doesn't wait for servers that are stopped. A server stopped through a whole TLS CA rotation has an expired certificate when it starts, so its agent joins with the start's fresh join token (§7.4.5), verifying the listener with the current bundle the start's user-data writes to `ca.pem`; its plan then brings the SSH CA's current keys. A provider that can't deliver user-data on start already leaves such a server `failed` (§7.4.5). An agent that was running but offline for the whole overlap is in the same place: its certificate has expired, so it needs a new join token, which a stop and start gives it.
- **Emergency rotation.** `--immediate` (`{"immediate": true}`, or the page's Replace now) takes all three steps at once for the SSH CA and the OIDC key, ignoring the periods: the new key is published and active at once and the old one retired at once. A key still retiring from an earlier rotation is retired first, so a compromised active key can be replaced at once even then. Each step is audited as its own entry, the rotation's with `immediate: true`. Servers whose agents are offline then refuse the gateway until their agent reconnects and reads its plan. Secret stores may refuse tokens signed by the new key, and keep trusting the old one, for up to an hour, until they fetch the JWKS again; the command says so, and an operator who can should make each store refetch it (restart Vault's JWT auth config, or update the identity provider's thumbprint or keys in AWS, GCP or Azure). The TLS CA has no immediate rotation, since every agent holding a certificate of the old CA would be cut off with no way to join again: a compromised TLS CA is rotated normally and its servers terminated and created again.

> **⚖ Trade-off.** An admin takes each step, and the periods don't wait for stopped or offline servers. Waiting for every server to confirm the new key could hold a rotation open forever; a server that missed the whole overlap needs a new join token anyway, which a start brings with the current keys.

### 8.8 Accessibility

The web UI meets WCAG 2.2 AA. The web terminal and the session player have keyboard controls for every action and screen-reader labels; the player's controls are reachable without a mouse, and the terminal announces session events (joins, warnings) through a live region.

## 9. Architecture overview

One Go binary, `tidepool`, runs as the control server (`tidepool server`), the agent (`tidepool agent`) and the CLI (every other subcommand).

```
   developer                                  control server (Docker, host networking)
 ┌────────────┐   ssh :22            ┌───────────────────────────────────────────────┐
 │ ssh / IDE  │─────────────────────►│ SSH gateway ──┐                               │
 │ mosh       │── udp 60000-61000 ──►│ mosh manager ─┼─► SSH hop ─┐                  │
 │ browser    │── https/wss ────────►│ HTTP: UI, API, │  + recorder │                  │
 │ tidepool   │                      │ previews, OIDC,│             │                  │
 └────────────┘                      │ tofu backend   │             │                  │
                                     │ lifecycle mgr, job queue,    │                  │
                                     │ provider runner (scripts,    │                  │
                                     │ tofu), reconciler            │                  │
                                     │ SQLite /data/tidepool.db     │                  │
                                     │ recordings /data/recordings  │                  │
                                     └──────────────┬───────────────┼──────────────────┘
                                                    │ provider APIs │ tunnel (agent dials out)
                                                    ▼               ▼  or private network
                                     ┌──────────────────────────────────────────┐
                                     │ server (VM)                              │
                                     │  sshd (trusts Tidepool SSH CA)           │
                                     │  tidepool agent ── secret stores (OIDC)  │
                                     │  /home/<user>  (home volume / sync / nfs)│
                                     │  /workspace    (data volume)             │
                                     └──────────────────────────────────────────┘
```

Subsystems of the control server:

- **HTTP server**: web UI, JSON API, SSE and WebSocket streams, previews, the OIDC issuer and the agent endpoints, which have a listener of their own whose TLS Tidepool ends with its TLS CA (§7.4.4). The OpenTofu state backend listens on a loopback port of its own (§7.33.1).
- **SSH gateway** and **mosh manager** (§7.11, §7.13), sharing one SSH hop and recorder. The hop checks host keys (§7.11.7) and reaches agentless hosts directly or through a relay agent's tunnel (§7.35.12).
- **Lifecycle manager**: idle and lifetime timers, pauses, warnings, pool sizing and recycling, quota checks.
- **Provider runner**: runs scripts and `tofu` with per-run state credentials.
- **Discovery runner**: runs discovery sources on their schedules as jobs and registers, updates and removes the hosts they find (§7.35.13).
- **Reconciler**: provider listing and orphan detection (§7.1.4).
- **Job queue**: durable jobs for provisioning, cleanup, archive and indexing, in the database, claimed under a renewed lease so a restart picks up what a crash left running (§7.34).
- **Recording store**: recordings on disk, indexing, archive and rehydrate.

On-disk layout:

- `/data/tidepool.db` - the database
- `/data/tidepool.yml` - configuration
- `/data/keys/` - gateway host key (`gateway-host.key`, Ed25519), SSH CA (`ssh-ca.key`, Ed25519), TLS CA (`tls-ca.key`, an ECDSA P-256 key with its self-signed root), OIDC signing key (`oidc-signing.key`, RSA 3072 for RS256), OpenTofu state key and provider env key; wrapped by an external KMS when `keys.kms` is set (§8.7.3). The gateway host key, SSH CA, TLS CA and OIDC key are made on the first start, with mode 0600, in a directory of mode 0700; key files are read without following symbolic links and refused, like the provider env key and the OpenTofu state key, when they are not regular files, when group or others can read or write them, or when another user owns them or the directory or others can write to the directory (a state key in its own `opentofu.state_key_file`, such as a mounted secret, may be reached through symbolic links, which are resolved once before the file they lead to is checked, and its directory isn't checked); and the fingerprint of each is recorded in the database (`pki_keys`); a rotated key's later generations are `<name>.<generation>.key`, such as `ssh-ca.2.key`, and a retired one's file is deleted (§8.7.4); the server refuses to start, naming the file, when one of them is missing or holds another key than the one recorded, rather than make a new one nothing issued before would match
- `/data/recordings/` - local recordings, including rehydrated ones
- `/data/providers/` - provider scripts and modules, and per-run working directories

## 10. Data model

### 10.1 Database schema (SQLite)

The main tables, with their key columns:

```sql
CREATE TABLE users (
  id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
  role TEXT NOT NULL,                 -- developer | admin
  source TEXT NOT NULL,               -- builtin | proxy
  display_name TEXT, email TEXT,
  password_hash TEXT, must_change_password INTEGER NOT NULL,
  uid INTEGER UNIQUE NOT NULL, gid INTEGER UNIQUE NOT NULL,
  shell TEXT, dotfiles_repo TEXT, setup_script TEXT,
  default_template_id TEXT, default_region TEXT,
  disabled_at TIMESTAMP, volumes_delete_after TIMESTAMP,
  last_seen_at TIMESTAMP, last_proxy_sign_in_at TIMESTAMP,
  proxy_name TEXT UNIQUE COLLATE NOCASE, proxy_linked_at TIMESTAMP, proxy_linked_by TEXT,  -- a built-in account's linked proxy identity and the inviting admin
  unlinked_proxy_name TEXT, unlinked_proxy_linked_at TIMESTAMP, proxy_unlinked_at TIMESTAMP,  -- the last link removed, until linked again
  created_at TIMESTAMP NOT NULL
);
CREATE TABLE web_sessions (id_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at TIMESTAMP NOT NULL, last_seen_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, absolute_expires_at TIMESTAMP NOT NULL);
CREATE TABLE invites (id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, role TEXT NOT NULL, user_id TEXT, proxy_name TEXT COLLATE NOCASE, created_by TEXT NOT NULL, created_via TEXT NOT NULL DEFAULT 'session', expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP, used_by TEXT, revoked_at TIMESTAMP);  -- user_id, proxy_name: the built-in account a link invite links and the proxy name that may accept it (role empty); created_via: session or proxy
CREATE TABLE ssh_keys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, public_key TEXT NOT NULL, fingerprint TEXT UNIQUE NOT NULL, name TEXT, created_via TEXT NOT NULL DEFAULT 'unknown', created_at TIMESTAMP NOT NULL);  -- created_via: session, proxy or unknown
CREATE TABLE api_tokens (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, prefix TEXT NOT NULL, scope TEXT NOT NULL, servers TEXT, created_by TEXT NOT NULL, created_via TEXT NOT NULL DEFAULT 'session', created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, last_used_at TIMESTAMP);  -- created_via: session or proxy
CREATE TABLE presets (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, options TEXT NOT NULL, UNIQUE (user_id, name));

CREATE TABLE providers (id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE, type TEXT NOT NULL, script_path TEXT NOT NULL, timeout INTEGER NOT NULL DEFAULT 0, env TEXT NOT NULL, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL);  -- database providers only (§7.25.1); type: script | opentofu; script_path: a script's file name, or an opentofu provider's module folder name, in <data_dir>/providers; timeout: nanoseconds, 0 the default; env: the variables, sealed with the provider env key and the id; health is kept in memory (§7.3.4)
CREATE TABLE home_credentials (user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, value TEXT NOT NULL, set_at TIMESTAMP NOT NULL, set_by TEXT, size INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, name));  -- per-user network home credentials (§7.9.6.1); value: sealed with the provider env key, the user's id and the name; set_by: the name of the admin who set it; size: the value's bytes, which a template's credentials keep within 256 KiB
CREATE TABLE templates (id TEXT PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE, source TEXT NOT NULL, current_version INTEGER NOT NULL, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL);  -- source: database | config (id config:<name>); names unique among database templates
CREATE TABLE template_versions (template_id TEXT NOT NULL REFERENCES templates (id) ON DELETE CASCADE, version INTEGER NOT NULL, spec TEXT NOT NULL, published_by TEXT NOT NULL, published_at TIMESTAMP NOT NULL, apply_policy INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (template_id, version));  -- spec: only the fields the version sets; published_by: a user id or config

CREATE TABLE vms (
  id TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE,  -- seq: the order servers were made in, for the list's pages
  owner_id TEXT NOT NULL, name TEXT NOT NULL,
  template_id TEXT NOT NULL, template_version INTEGER NOT NULL,
  provider_id TEXT NOT NULL, region TEXT NOT NULL, arch TEXT NOT NULL,
  state TEXT NOT NULL, instance_id TEXT, addresses TEXT,
  pool_state TEXT,                    -- null | unclaimed | claimed (§7.5); an unclaimed server's owner_id is ''
  is_job INTEGER NOT NULL DEFAULT 0,
  running_since TIMESTAMP, last_activity_at TIMESTAMP,
  lifetime_started_at TIMESTAMP,      -- when the max lifetime began: the first running, until a lifetime action stopped the server (§7.7.2); running and stopped servers that predate it begin a fresh lifetime from the upgrade
  lifetime_extension_seconds INTEGER NOT NULL DEFAULT 0,  -- how far users extended the current lifetime (§7.7.2); 0 again with each new lifetime
  agent_last_seen_at TIMESTAMP, agent_version TEXT,
  agent_missing_at TIMESTAMP,         -- when the running server's agent was flagged missing (§7.6.5); cleared by its next heartbeat or a change of state
  state_since TIMESTAMP,              -- when the server entered its state, which the bootstrap deadline counts from (§7.4.1)
  bootstrap_run TEXT,                 -- the bootstrap run under way, while provisioning or bootstrapping (§7.4.1)
  home_mode TEXT NOT NULL DEFAULT '', home_holder_vm_id TEXT,  -- volume | fresh | copy | network | local | unmounted | '' (no volumes), and for fresh the server holding the home volume (§7.9.3, §7.9.6)
  claim_pending INTEGER NOT NULL DEFAULT 0,   -- 1 a claim waiting for its volumes, 2 a job attaching them: no bootstrap run (§7.5)
  bootstrap_steps TEXT,               -- the run's steps, comma-separated; reports of other steps are refused
  bootstrap_token TEXT,               -- the join token the certificate of the agent that made the run comes from, directly or by renewal
  bootstrap_lines INTEGER NOT NULL DEFAULT 0,  -- the run's lines in the progress log, at most 100
  home_lines INTEGER NOT NULL DEFAULT 0,  -- the lines home messages wrote since the last run, at most 10 (§7.9.6)
  bootstrapped_at TIMESTAMP,          -- when a run last succeeded on the server's instance: the create reads it to go straight to running, and Plan leaves the setup script out once it is set; a create that makes a new instance clears it
  cost_hourly_cents REAL,             -- the provider's last hourly estimate (§7.21.2)
  accrued_at TIMESTAMP,               -- the start of the open cost period, while the server accrues
  error TEXT, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL,
  terminated_at TIMESTAMP
);
CREATE UNIQUE INDEX vms_owner_name ON vms (owner_id, name) WHERE terminated_at IS NULL;  -- a name is unique among its owner's servers that aren't terminated
CREATE TABLE vm_events (id INTEGER PRIMARY KEY, vm_id TEXT NOT NULL, at TIMESTAMP NOT NULL, kind TEXT NOT NULL, detail TEXT, step TEXT, status TEXT);  -- progress log and lifecycle; step and status: a bootstrap step's report (kind step)
CREATE TABLE installation (id TEXT PRIMARY KEY, created_at TIMESTAMP NOT NULL);  -- one row: the installation id on provider labels (§7.1.4)
CREATE TABLE vm_warnings (vm_id TEXT NOT NULL, reason TEXT NOT NULL, deadline INTEGER NOT NULL, lead_seconds INTEGER NOT NULL, sent_at TIMESTAMP NOT NULL, held INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (vm_id, reason, deadline, lead_seconds));  -- warnings sent (§7.22): reason idle, lifetime or pause, deadline in Unix seconds; held: it put its action back, which waits its lead; rows that stand for no timer are dropped once their deadline passes
CREATE TABLE pauses (id TEXT PRIMARY KEY, vm_id TEXT NOT NULL, set_by TEXT NOT NULL, holds_lifetime INTEGER NOT NULL, override INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, removed_at TIMESTAMP, removed_by TEXT);  -- kept after they end, while the timers or the server-hours quota read them: they leave out the time each held (§7.8)
CREATE TABLE vm_grants (vm_id TEXT NOT NULL, subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, permission_set_id TEXT NOT NULL, granted_by TEXT NOT NULL, PRIMARY KEY (vm_id, subject_kind, subject_id));  -- subject: user | group

CREATE TABLE volumes (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL,   -- home | data
  owner_id TEXT NOT NULL, vm_name TEXT,       -- data volumes belong to a server name
  provider_id TEXT NOT NULL, region TEXT NOT NULL, provider_volume_id TEXT,
  size_bytes INTEGER NOT NULL, resize_bytes INTEGER,  -- a grow's new size while the provider makes it, counted by the storage quota
  state TEXT NOT NULL,                        -- creating | available | attached | attaching | detaching | resizing | deleting | lost
  attached_vm_id TEXT, last_detached_at TIMESTAMP, error TEXT,
  create_called_at TIMESTAMP,                 -- when volume-create was first called without a failure answer: such unrecorded ones become lost, not dropped
  monthly_cents REAL, accrued_at TIMESTAMP,   -- the provider's monthly rate and the open cost period's start (§7.21.2)
  write_lease_vm_id TEXT,                     -- unused: a sync home's lease is in sync_homes
  delete_after TIMESTAMP,                     -- an unattached data volume's expiry (§7.29)
  expiry_warned INTEGER, expiry_warned_at TIMESTAMP,  -- the last expiry warning's lead in seconds, and when it was sent
  source_snapshot_id TEXT,                    -- the snapshot it was restored, cloned or seeded from
  scratch INTEGER NOT NULL DEFAULT 0,         -- a snapshot_copy home, deleted at terminate
  last_scheduled_at TIMESTAMP,                -- when the snapshot schedule last took (or first saw) it
  created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL
);  -- one live home per owner, provider and region; one live data volume per owner, server name, provider and region (not lost, deleting or scratch)
CREATE TABLE sync_homes (
  user_id TEXT PRIMARY KEY,
  lease_vm_id TEXT UNIQUE, lease_since TIMESTAMP,  -- the server holding the write lease (§7.9.5)
  lease_ready INTEGER NOT NULL DEFAULT 0,      -- its restore succeeded, so it may write
  unpushed INTEGER NOT NULL DEFAULT 0,         -- it stopped with changes its final push couldn't store
  measured_bytes INTEGER NOT NULL DEFAULT 0, measured_keys INTEGER NOT NULL DEFAULT 0, measured_at TIMESTAMP,  -- the control server's listing of the prefix; the storage quota counts it
  written_at TIMESTAMP,                        -- write URLs last presigned, so a report measures only after writes
  pending_bytes INTEGER NOT NULL DEFAULT 0, pending_keys INTEGER NOT NULL DEFAULT 0,  -- running totals of its sync_presigns rows
  last_push_at TIMESTAMP, last_push_vm_id TEXT, last_error TEXT, last_error_at TIMESTAMP,
  final_since TIMESTAMP,                       -- a terminate's first final push attempt, for its 15 minutes
  snapshot_bytes INTEGER NOT NULL DEFAULT 0, snapshot_keys INTEGER NOT NULL DEFAULT 0,  -- the measured snapshot pool (§7.29); the storage quota counts it
  snapshot_stale INTEGER NOT NULL DEFAULT 0,  -- the pool's last listing failed or went past its limit; the sync sweep lists it again
  snapshots_at TIMESTAMP,                      -- when the snapshot schedule last took (or first saw) the home
  restoring_snapshot_id TEXT,                  -- the snapshot the home is being restored from
  updated_at TIMESTAMP NOT NULL
);  -- vms also has sync_role, sync_restored_at, sync_pushed_at, sync_error, sync_attention, sync_return_state, sync_system, sync_held_at, sync_held_reason, sync_final_at, and sync_copy and sync_copy_snapshot_id (a snapshot_copy reader and the snapshot it restores, §7.9.5); users has home_excludes (JSON)
CREATE TABLE sync_presigns (user_id TEXT NOT NULL, key TEXT NOT NULL, bytes INTEGER NOT NULL,  -- one row per presigned PUT key until a measurement accounts for it
  presigned_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, PRIMARY KEY (user_id, key));
  -- each PUT URL presigned on a sync home until it expires, counted against its limits (§7.9.5)
CREATE TABLE provider_volume_modes (provider TEXT NOT NULL, mode TEXT NOT NULL, supported INTEGER NOT NULL,
  learned_at TIMESTAMP NOT NULL, PRIMARY KEY (provider, mode));  -- what a provider answered to volume-create and volume-attach (§7.9.3, §7.5)
CREATE TABLE snapshots (id TEXT PRIMARY KEY, volume_id TEXT NOT NULL, owner_id TEXT NOT NULL, kind TEXT NOT NULL, vm_name TEXT,
  provider_id TEXT NOT NULL, region TEXT NOT NULL, provider_snapshot_id TEXT,
  source_size_bytes INTEGER NOT NULL, size_bytes INTEGER NOT NULL, size_reported INTEGER NOT NULL,  -- size_bytes counts toward storage
  state TEXT NOT NULL,                        -- creating | available | deleting | lost
  scheduled INTEGER NOT NULL, created_by TEXT, error TEXT, create_called_at TIMESTAMP,
  source TEXT NOT NULL DEFAULT 'volume',      -- volume | sync: a sync home's has no volume_id, provider or region (§7.29)
  note TEXT,                                  -- why Tidepool took it, such as "before restore of <id>"
  before_restore INTEGER NOT NULL DEFAULT 0,  -- a sync home's snapshot taken before a restore: the last 5 are kept
  created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL);  -- kept when its volume is deleted

CREATE TABLE sessions (
  id TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE,  -- seq: start order, for the lists' pages
  target_kind TEXT NOT NULL, target_id TEXT NOT NULL, target_name TEXT NOT NULL, user_id TEXT NOT NULL,  -- target: vm | host; its name when the session started
  login TEXT, grant_id TEXT,
  relay_host_id TEXT, credential_ref_id TEXT,  -- the relay a session went through (§7.35.12); the secret ref a login used, never its value (§7.19.5)
  kind TEXT NOT NULL,                 -- ssh | mosh | web | job | exec | sftp | forward | agent
  path TEXT NOT NULL,                 -- gateway | direct (recorded by the server's agent, §7.12)
  command TEXT, pty INTEGER NOT NULL DEFAULT 0,  -- an exec session's command line or a subsystem's name, cut to 4KiB
  started_at TIMESTAMP NOT NULL, ended_at TIMESTAMP, end_reason TEXT,  -- exit | signal | client_closed | target_closed | gateway_closed | recording_failed | server_restart | max_duration | idle_disconnect | access_revoked
  exit_status INTEGER,                -- the status the target sent, null when it sent none
  client_addr TEXT, bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0,
  transfer TEXT,                      -- scp | sftp | rsync for a file transfer (§7.11.4), null otherwise
  files_incomplete INTEGER NOT NULL DEFAULT 0, files_omitted INTEGER NOT NULL DEFAULT 0,  -- the file list misses files or outcomes; files past the 1000 listed
  agent_ref TEXT                      -- a direct session's id on its agent, unique per server (§7.12)
);
CREATE TABLE session_files (
  session_id TEXT NOT NULL, seq INTEGER NOT NULL,  -- seq: the order the files started, from 1
  path TEXT NOT NULL, direction TEXT NOT NULL,  -- path on the server, cut to 1KiB; upload | download
  size_bytes INTEGER NOT NULL, transferred_bytes INTEGER NOT NULL,  -- scp's announced size or sftp's furthest offset; the bytes that went through
  outcome TEXT NOT NULL, error TEXT,  -- complete | partial | failed | unknown; the failing side's message
  PRIMARY KEY (session_id, seq)
);
CREATE TABLE session_joins (session_id TEXT NOT NULL, user_id TEXT NOT NULL, mode TEXT NOT NULL, joined_at TIMESTAMP NOT NULL, left_at TIMESTAMP);
CREATE TABLE recordings (
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL UNIQUE, policy TEXT NOT NULL,  -- output | output_input
  state TEXT NOT NULL,                -- recording | local | archived | rehydrated | deleted
  local_path TEXT, archive_ref TEXT, size_bytes INTEGER, sha256 TEXT,
  incomplete INTEGER NOT NULL DEFAULT 0,  -- stopped early: a failed write, or the server stopped while it ran (§7.15.2)
  legal_hold INTEGER NOT NULL DEFAULT 0, indexed_at TIMESTAMP,
  archive_after INTEGER, local_retention INTEGER, archive_retention INTEGER  -- seconds; the values that applied when the session started (§7.16)
);
CREATE VIRTUAL TABLE recording_text USING fts5 (recording_id UNINDEXED, output, commands);  -- added with search (§7.30.1)

CREATE TABLE previews (id TEXT PRIMARY KEY, vm_id TEXT NOT NULL, port INTEGER NOT NULL, protocol TEXT NOT NULL, subdomain TEXT UNIQUE NOT NULL, access TEXT NOT NULL, rate_rps INTEGER, rate_burst INTEGER);

CREATE TABLE secret_stores (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, type TEXT NOT NULL, config TEXT NOT NULL, stored_credential INTEGER NOT NULL DEFAULT 0);
CREATE TABLE secret_refs (id TEXT PRIMARY KEY, owner_kind TEXT NOT NULL, owner_id TEXT NOT NULL, store_id TEXT NOT NULL, remote_path TEXT NOT NULL, target_kind TEXT NOT NULL, target TEXT NOT NULL);  -- owner_kind: template | user | host_profile; target_kind: env | file | gateway (a login's credential, held by the gateway for one login and never written, §7.19.5)

CREATE TABLE permission_sets (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE, description TEXT, permissions TEXT NOT NULL, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL);
CREATE TABLE subject_permission_sets (subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, permission_set_id TEXT NOT NULL, PRIMARY KEY (subject_kind, subject_id, permission_set_id));  -- user | group; the set id may be config:<name>
CREATE TABLE groups (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE, description TEXT, proxy_group TEXT UNIQUE, created_at TIMESTAMP NOT NULL);
CREATE TABLE group_members (group_id TEXT NOT NULL, user_id TEXT NOT NULL, source TEXT NOT NULL, added_at TIMESTAMP NOT NULL, PRIMARY KEY (group_id, user_id));  -- source: local | proxy
CREATE TABLE home_files (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, path TEXT NOT NULL, mode INTEGER NOT NULL, content TEXT NOT NULL, secret_ref TEXT, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL, UNIQUE (user_id, path));  -- a user's own; a template's are its versions' home_files
CREATE TABLE home_archives (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, format TEXT NOT NULL, size_bytes INTEGER NOT NULL, sha256 TEXT NOT NULL, uploaded_at TIMESTAMP NOT NULL);  -- format: tar | tar.gz | zip
CREATE TABLE home_archive_chunks (archive_id TEXT NOT NULL REFERENCES home_archives(id) ON DELETE CASCADE, seq INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (archive_id, seq));  -- an archive's bytes, in pieces of at most 1 MiB
-- volumes.seeded_at and vms.home_seeded_at: when a home volume, and a server's own home, stopped being new (§7.9.2.1)
CREATE TABLE quotas (subject_kind TEXT NOT NULL, subject_id TEXT NOT NULL, quota TEXT NOT NULL, limit_value TEXT NOT NULL, action TEXT NOT NULL, updated_at TIMESTAMP NOT NULL, PRIMARY KEY (subject_kind, subject_id, quota));  -- subject_kind: user | group; action is '' for unlimited
CREATE TABLE cost_ledger (id INTEGER PRIMARY KEY, vm_id TEXT, volume_id TEXT, template_id TEXT, period_start TIMESTAMP NOT NULL, period_end TIMESTAMP NOT NULL, hourly_cents REAL, estimate_cents REAL NOT NULL, billed_to TEXT NOT NULL);  -- billed_to: user id or 'pool'; hourly_cents null when the provider reported no estimate
CREATE TABLE pool_status (template_id TEXT PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0, last_error TEXT, failed_at TIMESTAMP);  -- a warm pool's failures in a row since a pool server last became ready (§7.5)
CREATE TABLE quota_warnings (user_id TEXT NOT NULL, quota TEXT NOT NULL, period TEXT NOT NULL, level TEXT NOT NULL, at TIMESTAMP NOT NULL, PRIMARY KEY (user_id, quota, period, level));  -- the warnings already given; period: YYYY-MM; level: warn_at | limit

CREATE TABLE jobs (id TEXT PRIMARY KEY, kind TEXT NOT NULL, state TEXT NOT NULL, vm_id TEXT, payload TEXT NOT NULL, dedupe_key TEXT, attempts INTEGER NOT NULL, max_attempts INTEGER NOT NULL, next_run_at TIMESTAMP NOT NULL, lease_token TEXT, lease_expires_at TIMESTAMP, error TEXT, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL, finished_at TIMESTAMP, dismissed_at TIMESTAMP, initial_backoff_ms INTEGER NOT NULL DEFAULT 0, stuck_at TIMESTAMP, held_by TEXT);  -- state: pending | running | succeeded | failed | cancelled; max_attempts 0 retries until success; initial_backoff_ms: the job's first wait, the queue's default when 0 (§7.34.1); stuck_at: when a job that retries until success failed 5 attempts in a row (§7.34.2); held_by: the degraded provider a pending job waits for (§7.34.4)
CREATE TABLE needs_attention (id TEXT PRIMARY KEY, kind TEXT NOT NULL, provider_id TEXT NOT NULL, instance_id TEXT NOT NULL DEFAULT '', vm_id TEXT NOT NULL DEFAULT '', instance_state TEXT NOT NULL DEFAULT '', labels TEXT NOT NULL DEFAULT '{}', job_id TEXT, first_seen_at TIMESTAMP NOT NULL, last_seen_at TIMESTAMP NOT NULL, UNIQUE (kind, provider_id, instance_id, vm_id));  -- reconciliation's items (§7.1.4); kind: orphan_resource | orphan_row | state_mismatch; job_id: the destroy job
CREATE TABLE reconcile_checks (provider_id TEXT PRIMARY KEY, checked_at TIMESTAMP NOT NULL, error TEXT NOT NULL DEFAULT '', unsupported INTEGER NOT NULL DEFAULT 0);  -- each provider's last reconciliation check
CREATE TABLE run_jobs (id TEXT PRIMARY KEY, vm_id TEXT NOT NULL, user_id TEXT NOT NULL, command TEXT NOT NULL, artifact_path TEXT, keep_on_failure INTEGER NOT NULL, exit_code INTEGER, started_at TIMESTAMP, ended_at TIMESTAMP);
CREATE TABLE provider_state (resource_key TEXT NOT NULL, kind TEXT NOT NULL, state BLOB, lock_id TEXT, lock_info TEXT, updated_at TIMESTAMP NOT NULL, PRIMARY KEY (resource_key, kind));  -- resource_key: <provider id>/<resource>; kind: script (a script's blob) | tofu (the http backend's state and lock) | tofu-inputs (a module's last inputs for a server, volume or snapshot, §7.3.2, §7.33.1) | tofu-lock (a kept lock file, resource_key <provider id>/ or <provider id>/lock:<folder>, §7.3.2)

CREATE TABLE hosts (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, profile_id TEXT NOT NULL, mode TEXT NOT NULL, address TEXT, state TEXT NOT NULL, agent_last_seen_at TIMESTAMP, enrolled_by TEXT NOT NULL, enrolled_at TIMESTAMP NOT NULL, deregistered_at TIMESTAMP, relay INTEGER NOT NULL DEFAULT 0, relay_selector TEXT, discovery_source_id TEXT, discovery_ref TEXT, gone_at TIMESTAMP);  -- mode: agent | agentless; relay: an agent host an admin marked as a relay (§7.35.12); relay_selector: an agentless host's own selector, JSON labels (null inherits the profile's); discovery_source_id, discovery_ref (the instance id), gone_at: a discovered host (§7.35.13)
CREATE TABLE host_labels (host_id TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY (host_id, key));  -- source: enrollment | ui | agent | discovery
CREATE TABLE host_profiles (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, current_version INTEGER NOT NULL);  -- a version's spec also holds relay_selector, injected_credentials and recording_retention (§7.35.2)
CREATE TABLE host_profile_versions (profile_id TEXT NOT NULL, version INTEGER NOT NULL, spec TEXT NOT NULL, published_by TEXT NOT NULL, published_at TIMESTAMP NOT NULL, PRIMARY KEY (profile_id, version));
CREATE TABLE join_tokens (id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, target_id TEXT, profile_id TEXT, labels TEXT, created_by TEXT NOT NULL, created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP, used_by TEXT, revoked_at TIMESTAMP);  -- servers' and hosts' join tokens (§7.4.4, §7.35.1); kind: vm (target_id the server) | host (profile_id and labels, JSON); token_hash: SHA-256; used_by: vm:<id> or host:<id>
CREATE TABLE agent_certs (serial TEXT PRIMARY KEY, agent_kind TEXT NOT NULL, agent_id TEXT NOT NULL, join_token_id TEXT, not_before TIMESTAMP NOT NULL, not_after TIMESTAMP NOT NULL, issued_at TIMESTAMP NOT NULL, revoked_at TIMESTAMP, revoke_reason TEXT, replaced_by TEXT, client_ip TEXT);  -- every agent certificate issued (§7.4.4), checked on each agent request; revoke_reason: renewed | rejoined | terminated | deregistered | replaced (a create retry made a new instance); client_ip: the address it was issued to; join_token_id: the join token it was issued from, or, once the certificates before it were purged, the one its renewals started from
CREATE TABLE pki_keys (name TEXT NOT NULL, generation INTEGER NOT NULL, file TEXT UNIQUE NOT NULL, fingerprint TEXT NOT NULL, state TEXT NOT NULL, created_at TIMESTAMP NOT NULL, activate_at TIMESTAMP, activated_at TIMESTAMP, retire_at TIMESTAMP, retired_at TIMESTAMP, PRIMARY KEY (name, generation));  -- every generation of the keys in /data/keys (§9, §8.7.4) with the SHA-256 fingerprint of its public key, never the key; name: ssh-ca.key | tls-ca.key | oidc-signing.key | gateway-host.key; file: the name for the first generation, <name>.<generation>.key after; state: next | active | retiring | retired, at most one of each of the first three per name; activate_at, retire_at: when the server takes the next step
CREATE TABLE access_requests (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, host_id TEXT, label_selector TEXT, login TEXT NOT NULL, sudo INTEGER NOT NULL, reason TEXT NOT NULL, duration_seconds INTEGER NOT NULL, state TEXT NOT NULL, created_at TIMESTAMP NOT NULL, decided_at TIMESTAMP);  -- state: pending | approved | denied | cancelled | expired
CREATE TABLE access_approvals (request_id TEXT NOT NULL, approver_id TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT, at TIMESTAMP NOT NULL, PRIMARY KEY (request_id, approver_id));
CREATE TABLE access_grants (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, host_id TEXT, label_selector TEXT, login TEXT NOT NULL, sudo INTEGER NOT NULL, source TEXT NOT NULL, request_id TEXT, starts_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, revoked_at TIMESTAMP);  -- source: jit | breakglass
CREATE TABLE breakglass_reviews (grant_id TEXT PRIMARY KEY, reviewer_id TEXT, outcome TEXT, notes TEXT, completed_at TIMESTAMP);
CREATE TABLE host_keys (id TEXT PRIMARY KEY, target_kind TEXT NOT NULL, target_id TEXT NOT NULL, algorithm TEXT NOT NULL, public_key TEXT NOT NULL, fingerprint TEXT NOT NULL, source TEXT NOT NULL, state TEXT NOT NULL, seen_at TIMESTAMP NOT NULL, decided_by TEXT, decided_at TIMESTAMP, UNIQUE (target_kind, target_id, fingerprint));  -- target: vm | host; source: agent | pasted | provider | first_use; state: pinned | pending (first key seen, awaiting an admin) | changed (presented and not matching, §7.11.7) | retired; decided_by: an admin, or agent
CREATE TABLE discovery_sources (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL COLLATE NOCASE, provider_id TEXT NOT NULL, region TEXT, filter TEXT NOT NULL, profile_id TEXT NOT NULL, label_map TEXT NOT NULL, relay_selector TEXT, schedule TEXT NOT NULL, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL);  -- database sources only (§7.25.1); filter, label_map and relay_selector are JSON
CREATE TABLE discovery_runs (id TEXT PRIMARY KEY, source_id TEXT NOT NULL, started_at TIMESTAMP NOT NULL, finished_at TIMESTAMP, state TEXT NOT NULL, found INTEGER, added INTEGER, updated INTEGER, gone INTEGER, removed INTEGER, error TEXT);  -- state: running | succeeded | failed; a declared source's id is config:<name>

CREATE TABLE web_sessions (...);    -- as Logpond
CREATE TABLE activity_events (id INTEGER PRIMARY KEY AUTOINCREMENT, at TIMESTAMP NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL, actor_id TEXT, actor_name TEXT NOT NULL, owner_id TEXT, target_type TEXT, target_id TEXT, target_name TEXT, summary TEXT NOT NULL);  -- the activity feed (§7.24); kind: lifecycle | session | job
CREATE TABLE audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT, at TIMESTAMP NOT NULL, actor_kind TEXT NOT NULL, actor_id TEXT, actor_name TEXT NOT NULL, token_id TEXT, client_ip TEXT, request_id TEXT, request TEXT, action TEXT NOT NULL, outcome TEXT NOT NULL, target_type TEXT, target_id TEXT, target_name TEXT, details TEXT, status INTEGER, error_code TEXT, repeat_count INTEGER NOT NULL DEFAULT 1, last_at TIMESTAMP);  -- actor_kind: user | token | system | agent | anonymous; outcome: success | failure
CREATE TABLE webhooks (id TEXT PRIMARY KEY, url TEXT NOT NULL, kind TEXT NOT NULL, events TEXT NOT NULL, secret_ref TEXT);
```

`users.uid` and `users.gid` start at a configured base and are never reused. `run_jobs` are user-facing non-interactive jobs (§7.31); `jobs` is the internal job queue.

### 10.2 Recording format

Recordings are asciicast v2 files (§7.15.2), one per session, named `{recording_id}.cast` under `/data/recordings/YYYY/MM/DD/` (the session's start date in UTC), with mode 0600. The archive layout mirrors it under the backend's prefix.

## 11. Frontend stack

The stack is Logpond's (Logpond §11): server-rendered HTML, HTMX for server interactions, Alpine.js for client state, a small custom stylesheet in the Tide look, all embedded in the binary with no build step and no CDN. The differences:

- **xterm.js** and its fit add-on, loaded only on pages with a terminal or live session view (§7.14).
- **asciinema-player**, loaded only on the session player page.
- **HTMX's SSE extension** for the activity feed and the servers list and cards, alongside the WebSocket extension Logpond already uses; a server's detail page reads its JSON stream (§13.11) with `EventSource` to append progress lines.
- **Mobile layouts** for every page (§12).
- **Alpine.js's CSP build**, so the Content-Security-Policy needs neither `'unsafe-eval'` nor `'unsafe-inline'`. Every UI response carries that policy (scripts, styles, fonts and connections from the server only; `frame-ancestors 'none'`), with `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` and `X-Content-Type-Options: nosniff`. Templates have no inline scripts, styles or style attributes, and HTMX runs with `allowEval` off. A page that needs more sets its own policy: the terminal and session player pages allow the inline styles xterm.js and asciinema-player add, and the session player (replay) page also needs `'wasm-unsafe-eval'` for asciinema-player's WebAssembly.
- **Vendored files** are committed in `internal/ui/static/vendor/`, at versions pinned in `internal/ui/package-lock.json` and checked by CI, and every static file is served at a URL with a hash of its content, cached for a year, and gzipped when the browser accepts it.

The main pages keep Logpond's approximately-60KB gzipped budget; the terminal and player pages are measured and reported separately.

## 12. Visual style

Tidepool uses Tide, the theme shared by the Dokku projects, with Logpond's type, color, spacing, theme modes (Auto, Light, Dark) and density rules (Logpond §12). The theme is kept in a `tidepool_theme` cookie per browser, which the server reads to render the page in that theme. Tidepool adds:

- **State colors** for server states: running, stopped, transitional states (pending, provisioning, bootstrapping, stopping, terminating), failed, and paused as an overlay.
- **Countdown chips** for idle and lifetime timers, which change color as warnings approach.
- **Mobile layouts**: the server cards become a sideways strip above the full-width activity feed, server detail sections stack under a two-by-two grid of actions, the top bar's links move into a slide-in menu, and the terminal fills the screen with the two-row on-screen key bar (§7.14).
- **States and timers**: a server state is a colored dot followed by the state's name. Timers are outlined monospace chips (`idle 52m`) that turn amber within the warning window and red in the final minute; paused shows as an amber chip (`paused until 18:00`).
- **CLI output**: progress is one line per step with a checkmark (or a cross on failure) and its duration, followed by a one-line summary with the timers; failures name what happened and the next commands to run. Tables are plain aligned columns with the state word in its color; `--plain` and `--json` follow cli-skeleton.

The chosen designs are recorded in `docs/internals/ui-layout.md`.
- **Terminal and player** use the monospace font from Logpond §12.2 and follow the theme's light and dark palettes. Their pages carry their own Content-Security-Policy (§11), the replay page with `'wasm-unsafe-eval'` for asciinema-player, and both with inline styles, which xterm.js and asciinema-player set.

## 13. API specification

### 13.1 General conventions

- JSON over HTTPS under `/api`. Fragment endpoints for the UI live under `/ui` and are not part of the contract, as in Logpond §11.2.
- Authentication: a web session cookie or `Authorization: Bearer tp_...` API token (§7.26.3). Agent endpoints use the agent's mTLS certificate.
- The API is unversioned, as in Logpond. The CLI and server ship together, and the CLI warns when its version differs from the server's.
- Errors: `{"error": {"code": "...", "message": "...", "details": {}}}` with the HTTP status. Common codes: `bad_request`, `unauthorized`, `forbidden`, `not_found`, `method_not_allowed`, `conflict`, `quota_exceeded`, `provider_degraded`, `template_not_allowed`, `internal_error`. Access codes (§7.26): `session_required`, `insufficient_scope`, `name_taken`, `config_managed`, `proxy_group_taken`, `too_many_tokens`, `must_change_password`. Templates (§7.2) also answer `name_taken`, `config_managed`, `version_conflict` and `template_in_use`, and providers (§7.25.1) `name_taken`, `config_managed` and `provider_in_use`; a template that doesn't validate answers `bad_request` with `details.field` and `details.problems`.
- Long operations return `202` with a job id; `GET /api/jobs/{id}` reports progress, and the server's event stream (§13.11) carries the progress log.
- Lists are paginated with an opaque `cursor` and `limit` (default 50, at most 200). A page carries `next_cursor`, absent on the last page.
- Every response carries an `X-Request-Id` header, which the server log names. A request may send its own (up to 128 letters, digits, `-`, `_`, `.`, `:` or `/`); otherwise the server makes one.
- The contract is `api/openapi.yaml` (OpenAPI 3.0.3). Go models are generated from it, and tests check every response against it.

### 13.2 Servers

| Method and path                        | Purpose                                                    |
| -------------------------------------- | ---------------------------------------------------------- |
| `GET /api/vms`                         | List servers the caller can see, newest first and paged (filters: owner, state, template, name). Terminated servers are listed only with `state=terminated`. |
| `POST /api/vms`                        | Create. Body: all optional: `name`, `template`, `region`, `data_size`, `repo`, `branch`, `preset`, `pause`, `queue`. Returns `202` with the server and job id. A name the caller already uses answers `409 name_taken`, and a template whose provider is degraded `409 provider_degraded` unless `queue` is true (§7.34.4). `pause` is a duration that pauses the new server's timers, as `PUT /api/vms/{id}/pause` does. `data_size` is the size of a new data volume (§7.9.4), and a data volume or home volume held by another server answers `409 volume_in_use` (§7.9.3). `repo`, `branch` and `preset` are refused (`400`) until their features arrive. |
| `GET /api/vms/{id}`                    | Detail, including `timers` (when the idle and lifetime actions run, with the pause counted, and the lifetime's extension), `pause` (the pause in force, who set it and whether an admin's override), previews and grants, and the agent's `agent_last_seen_at`, `agent_version` and `last_activity_at` (§7.6.3), the `agent_missing` (§7.6.5) and `waiting_for_provider` (§7.34.4) flags, and `warning`, the pending warning (§7.22): its `reason` (`idle`, `lifetime` or `pause`), `action`, `at` and `warned_at`, from the first warning until the action runs or the deadline moves by the warning's time. The list carries `warning` too. |
| `POST /api/vms/{id}/start`             | Start a stopped server.                                    |
| `POST /api/vms/{id}/stop`              | Stop.                                                      |
| `DELETE /api/vms/{id}`                 | Terminate. A stopped sync home holder with unpushed changes answers `409 sync_unpushed`; `force=true`, for admins only (`403` otherwise), drops its write lease without a push (§7.9.5). |
| `PUT /api/vms/{id}/pause`              | Pause (§7.8). Body, optional: `expires_at` or `duration`, else as long as is allowed: the template's longest pause, or what `pause.max_total` leaves when that is less. Past `pause.max` or `pause.max_total` answers `400`, and a template with pausing off `409 pause_not_allowed`, unless an admin overrides; never more than 100 years ahead; the answer holds the server, `override` and `limit`. |
| `DELETE /api/vms/{id}/pause`           | Remove the pause, so the timers resume. Without one, `409 not_paused`; a terminating, terminated or failed server `409 conflict`. |
| `POST /api/vms/{id}/extend`            | Extend the lifetime (§7.7.2). Body: `duration`. Past `extend.max_total` answers `400`, a template with extending off `409 extend_not_allowed`, unless an admin overrides, and a server whose lifetime hasn't begun `409 no_lifetime`; the answer holds the server, `override` and `limit`. |
| `GET /api/vms/{id}/events`             | Progress log and lifecycle events. A bootstrap step's event (`kind` `step`) names its `step` and `status` (§7.4.1). |
| `PUT /api/vms/{id}/grants/{kind}/{id}` | Share with a user or group (`kind` is `user` or `group`) under a permission set. `DELETE` to unshare. |
| `POST /api/vms/{id}/home/apply`        | Re-apply the caller's home files and archives (§7.9.2.1). Without `confirm` it writes nothing and answers the files it would write and overwrite, and `overwrite_digest`; with it, sending the preview's `overwrite_digest` and `overwritten`, what it wrote. Only the owner (`403 not_owner`); a server that isn't running or whose agent isn't connected answers `409`, and an owner with an apply in flight or 10 previews in the last minute `429`. |
| `POST /api/vms/{id}/dotfiles/run`      | Re-run the owner's dotfiles.                               |
| `GET /api/vms/{id}/host-keys`          | The server's pinned SSH host keys and any pending or changed key (§7.11.7). |
| `GET /api/gateway`                     | The host and port users reach the SSH gateway at, for `tidepool ssh-config` (§7.11.2): `gateway.advertise_addr` when it is set, else the host of `server.public_url` (the request's when it is empty, refused with 400 when it isn't a hostname or an IP address) and the port the gateway listens on. Any signed-in caller or token. |
| `POST /api/admin/vms/{id}/host-keys/{key_id}/accept` | Admin: accept a presented key as pinned, in place of the keys pinned before (audited). |
| `POST /api/admin/vms/{id}/host-keys/{key_id}/dismiss` | Admin: dismiss a presented key without pinning it (audited). |

Owners see and act on their own servers, and admins on every server, signed in through the browser or with an `admin` token; an admin's `read` or `vm_control` token reaches only the admin's own servers (§7.26.3), and the activity feed follows the same rule. A developer sees other users' servers once they are shared (§7.17.1). A server the caller can't see answers `404`. Create, start, stop, terminate, pause, removing a pause and extend need the `vm_control` scope; an API token limited to servers sees and acts on only those, and can't create one (`403 forbidden`). An action the server's state doesn't allow answers `409 conflict`.

### 13.3 Volumes and snapshots

| Method and path                               | Purpose                                                 |
| --------------------------------------------- | ------------------------------------------------------- |
| `GET /api/volumes`                            | List the caller's volumes.                              |
| `GET /api/volumes/{id}`                       | Detail. Another user's volume answers 404, except to an admin. |
| `POST /api/volumes/{id}/attach`, `/detach`    | Attach a data volume to another of the owner's stopped servers (same provider and region), or detach it from its stopped server (§7.9.4). |
| `PATCH /api/volumes/{id}`                     | Grow a data volume (`{"size": "100G"}`).                |
| `DELETE /api/volumes/{id}`                    | Delete a volume that isn't attached (`202`, §7.29).      |
| `POST /api/volumes/{id}/snapshots`            | Snapshot now (`202`).                                   |
| `GET /api/volumes/{id}/snapshots`             | List the volume's snapshots.                            |
| `GET /api/snapshots`                          | List the caller's snapshots, of volumes since deleted too. |
| `GET /api/snapshots/{id}`, `DELETE /api/snapshots/{id}` | Read a snapshot, or delete it (`202`).        |
| `POST /api/snapshots/{id}/restore`            | Restore into a new volume (`202`); cloning into a new server's data volume is `data_snapshot` on `POST /api/vms`. |
| `POST /api/snapshots/{id}/restore-home`       | Restore a sync home from its snapshot, in place, after a snapshot of the home first (`202`, the snapshot and `before_snapshot`). |
| `POST /api/me/home/snapshots`                 | Snapshot the caller's sync home now (`202`; `429` past 10 snapshots and restores an hour). |
| `POST /api/users/{id}/home/snapshots`         | Snapshot a user's sync home now, for admins (`202`).    |

A server's detail (`GET /api/vms/{id}`) carries its `volumes` and its `home`: `volume`, `fresh` or `copy` with the server that holds the home volume, or `none`. A volume carries its `delete_after`, `source_snapshot_id` and `scratch`. A snapshot carries its `source`, `volume` or `sync`, and its `note`, such as "before restore of <id>". A sync home server's `sync` carries its home's `snapshot_bytes`, and `copy` and `copy_of` for a `snapshot_copy` reader. The CLI has `tidepool volumes list`, `volumes attach`, `volumes release` (detach), `volumes grow`, `volumes snapshot` and `volumes destroy`, naming a volume by its id or a data volume by its server name, `tidepool snapshots list`, `snapshots delete` and `snapshots restore` (with `--sync-home` for a sync home's snapshot), `tidepool home snapshot`, and `tidepool create --data-size` and `--data-snapshot`.

### 13.4 Sessions and recordings

| Method and path                               | Purpose                                                  |
| --------------------------------------------- | -------------------------------------------------------- |
| `GET /api/sessions`                           | List and search (metadata filters, `q` for output and command text). |
| `GET /api/sessions/{id}`                      | Detail.                                                  |
| `GET /api/sessions/{id}/live` (WebSocket)     | Watch or join (`mode=view` or `mode=write`).             |
| `GET /api/recordings/{id}.cast`               | Download.                                                |
| `POST /api/recordings/{id}/export`            | Build a signed export bundle; returns a job id.          |
| `POST /api/recordings/{id}/rehydrate`         | Fetch from the archive for playback.                     |
| `PUT /api/recordings/{id}/hold`, `DELETE`     | Set or lift legal hold (admins).                         |

`GET /api/sessions` lists newest first, filtered by `server` and `user` and paged by cursor; `q` comes with search (§7.30.1). A file transfer has a `transfer` object with its protocol and, once an scp or sftp session has ended, whether its file list is incomplete and how many files it didn't list; the detail adds its `files` then (§7.11.4). rsync lists no files. A session the caller can't see (§7.15.2) answers `404`, as one that doesn't exist does, and so does its recording. A recording still being recorded, or no longer on the control server's disk, answers `409` until rehydrating comes with the archive (§7.16). The `.cast` is served as `application/x-asciicast`.

### 13.5 Previews

| Method and path                     | Purpose                                                       |
| ----------------------------------- | ------------------------------------------------------------- |
| `GET /api/vms/{id}/previews`        | List.                                                         |
| `POST /api/vms/{id}/previews`       | Add: `port`, optional `subdomain`, `access` (`private` or `public`, unless the template forces one). |
| `PATCH /api/previews/{id}`, `DELETE`| Change or remove.                                             |

### 13.6 Terminal

`GET /api/vms/{id}/terminal` upgrades to a WebSocket that carries terminal input and output and resize messages for a web terminal session (§7.14), on the caller's own server (`404` for one they can't see, `403` for one they see but don't own). Only a browser signed in with a web session or the auth proxy may open one; an API token gets `403 session_required`, since a token's WebSocket would come with no origin to check. The request must come from the UI's own origin: `Origin` must name the request's host, and `Sec-Fetch-Site`, when sent, must be `same-origin`, otherwise `403 cross_origin`. `cols` and `rows` give the starting size (80 by 24 when left out).

The browser sends binary messages with input and text messages with `{"type":"resize","cols":N,"rows":N}`; sizes are bounded to 1-500. The server sends binary messages with output and, when the session ends, `{"type":"exit","status":N}` (`status` left out when it ended without one), then closes normally. A message larger than 64KiB closes the WebSocket with 1009; the page sends input in messages of at most 32KiB, gathered for an animation frame, so a long paste or fast mouse motion stays within the limits. Input is limited by bytes: 1MiB a second after a burst of 4MiB, each message counting 64 bytes besides its own, which a mouse reporting motion at 144Hz or a paste of a few megabytes stays well within; resize messages are limited to 20 a second after a burst of 100. Breaking either closes the WebSocket with 1008, any other text message closes it with 1003, and a browser that stops answering pings (every 30 seconds) is dropped. The user's web session is still live while they type: input slides its idle expiry (`auth.session.idle_timeout`) as a request does, at most once a minute, so a long terminal session isn't signed out mid-command; an expired or revoked session isn't brought back, and the absolute lifetime is unchanged.

### 13.7 Users, keys, tokens and presets

Signing in: `POST /api/session` (`{"username", "password"}`, sets the session cookie), `DELETE /api/session` (signs out), `POST /api/invites/accept`. `POST /api/me/password` changes the password (`current_password` is left out when the password is temporary).

`GET/PATCH /api/me`, `GET/POST/DELETE /api/me/keys`, `GET/POST/DELETE /api/me/tokens`, `GET/POST/PATCH/DELETE /api/me/presets`, `GET/PUT /api/me/notifications`, `GET/POST/PATCH/DELETE /api/me/home-files` (`409 path_taken`, `409 too_many_files`), `GET/POST/DELETE /api/me/home-archives` (the archive is the request body, with `?name=`, as `application/octet-stream`, `application/zip`, `application/x-tar` or `application/gzip`; 50MB each, `413 payload_too_large`, 200MB per user, `409 archives_full`, and one upload at a time per user, `429 upload_busy`), `GET /api/me/quotas` (the user's quotas in effect, where each comes from, and the month's use, §7.21). Admins: `GET/POST/PATCH /api/users`, `GET /api/users/{id}/keys`, `POST /api/users/{id}/disable`, `POST /api/users/{id}/enable`, `GET /api/invites` (the pending invites, without their tokens), `POST /api/invites` (answers the link once), `DELETE /api/invites/{id}` (revokes an unused invite), `DELETE /api/users/{id}/proxy-link` (unlinks a built-in account from its proxy identity), `DELETE /api/users/{id}/keys/{key_id}` (removes a user's SSH key), `GET /api/users/{id}/home-credentials` (the user's network home credentials without their values, §7.9.6.1), `PUT /api/users/{id}/home-credentials/{name}` (`{"value"}`, base64 of at most 64 KiB) and `DELETE /api/users/{id}/home-credentials/{name}`. `POST /api/invites` takes `role` for a role invite or `user_id` and `proxy_name` for a link invite (§7.26.2).

Tokens and access (§7.26.3 to §7.26.5): `POST /api/me/tokens` (`{"name", "scope", "servers", "expires_at" or "expires_in_days"}`, browser session only) answers `201` with the token and its `value`, once; `GET /api/me/tokens` and `DELETE /api/me/tokens/{id}`. `GET /api/me/access` answers the user's groups, permission sets and effective permissions. Admins: `GET/POST /api/users/{id}/tokens` (creating is browser session only, `read` or `vm_control` scope), `DELETE /api/users/{id}/tokens/{token_id}`, `GET /api/users/{id}/access`, and `PUT/DELETE /api/users/{id}/permission-sets/{set_id}` (assigning again changes nothing). Token lists aren't paginated, as a user has at most 100.

### 13.8 Admin

`/api/admin/templates` (list, create, publish a version with `apply_policy_to_running`, test provision), `/api/admin/providers`, `/api/admin/discovery-sources` (§13.13), `/api/admin/secret-stores`, `/api/admin/permission-sets`, `/api/admin/groups`, `/api/admin/templates/{id}/home-files`, `/api/admin/quotas`, `/api/admin/pools`, `/api/admin/needs-attention` (orphans and stuck cleanups, with `adopt`, `destroy`, `remove` and `relink` actions, and host keys that changed or await acceptance, §7.11.7, with `accept` and `dismiss` actions; see below), `/api/admin/audit`, `/api/admin/keys` (key rotation, below), `POST /api/admin/reload`.

Quotas (§7.21): `GET /api/admin/quotas` answers the month (UTC), `warn_at`, the defaults, every user and group setting, each user's quotas in effect with their use, and each template's hours and estimated cost this month; `PUT /api/admin/quotas/{kind}/{id}/{quota}` (`kind` is `user` or `group`, `id` an id or a name; body `{"limit", "action"}`) sets one and `DELETE` removes it (`404` when there is none).

Warm pools (§7.5): `GET /api/admin/pools` answers each template's pool that is on or still has servers, by template name (its mode, region, time zone, target now, peak, max age, ready and booting servers, when the oldest ready one was made, its failures in a row with the last error, whether it can't fill, a `problem` that keeps it from making servers, and its cost this month), with the pool budget (`budget_cents`, null when off), what unclaimed pool servers cost this month (`spend_cents`, `spend_known`) and whether the budget is spent (`exhausted`). `GET /api/admin/pools/{template}/servers` answers the template's unclaimed pool servers that aren't terminated, oldest first (`404` for an unknown template). A server's `pool_state` is `unclaimed` or `claimed` for a pool server. These take admin-scope tokens.

Groups and permission sets (§7.26.4, §7.26.5): `GET/POST /api/admin/groups`, `GET/PATCH/DELETE /api/admin/groups/{id}` (`GET` answers the members and sets; `PATCH` takes `name`, `description` and `proxy_group`, `""` unlinking), `PUT/DELETE /api/admin/groups/{id}/members/{user_id}`, `PUT/DELETE /api/admin/groups/{id}/permission-sets/{set_id}`, `GET/POST /api/admin/permission-sets` and `GET/PATCH/DELETE /api/admin/permission-sets/{id}` (sets declared in the configuration are listed first, read-only; a database set hidden by one is listed with `hidden_by_config`). Neither list is paginated.

Templates (§7.2, §7.28): `GET/POST /api/admin/templates` (`POST` takes `name` and `spec`), `GET/PATCH/DELETE /api/admin/templates/{id}` (`PATCH` renames), `GET/POST /api/admin/templates/{id}/versions` (`POST` publishes `spec` with `apply_policy_to_running` and an optional `base_version`, answering the template, `changed` and `policy_changed`: `201` for a new version, `200` when nothing changed, `409 version_conflict` when `base_version` isn't current) and `GET /api/admin/templates/{id}/versions/{version}`. `GET /api/admin/templates/{id}/home-files` answers the current version's home files, and `PUT` publishes a version with `files` as a publish does (`base_version`, `apply_policy_to_running`). A template shows its `spec`, its `settings` in effect, the `overridden` keys, its `problems` and whether it is `usable`. Declared templates are listed first. `GET /api/templates` and `GET /api/templates/{id}` show any signed-in user, admins included, a summary of the usable templates their permission sets allow (`404` for any other, §7.28). None of these lists is paginated.

Providers (§7.3, §7.25.1): `GET /api/admin/providers` and `GET /api/admin/providers/{id}` show each provider's id, name, type, source (`config` or `database`), whether a declared provider hides it, script path and timeout, the names of its `env` variables and whether each has a value (never the value), `pass_env` (declared providers only), health (§7.3.4), last failure and unsupported modes. A script provider has a `script` object and an OpenTofu provider a `module` object (`path`, `source` and `timeout`). `POST /api/admin/providers` makes a database provider from a name, a type (`script`, the default, or `opentofu`), a script file name or module folder name in the scripts folder, a timeout and `env`. `PATCH /api/admin/providers/{id}` changes the script or module (which clears the variables' values) and timeout, and takes `env` as a map where a string sets or replaces a variable, `null` removes it, and a variable left out stays. `DELETE /api/admin/providers/{id}` deletes one no template names (`409 provider_in_use` otherwise). `GET /api/admin/providers/scripts` lists the folder, the scripts in it a provider can use and the variables `providers_allowed_env` lets one set; `GET /api/admin/providers/modules` lists the module folders in it the same way. Declared providers answer writes with `409 config_managed`. The API takes admin-scope tokens, so the CLI can manage providers; the admin page's forms need a browser session, like the other admin pages' writes.

Needs attention (§7.1.4, §7.34.3): `GET /api/admin/needs-attention` answers the oldest 500 items (`id`, `kind` - `orphan_resource`, `orphan_row` or `state_mismatch` - the provider, the instance's id, state and labels, the server when there is one, a destroy job's state and error, and when each was first and last seen), their `total`, each provider's last check, and the oldest 500 SSH host keys that wait for an admin (`host_keys`, each with its server, owner, state, algorithm, fingerprint, the pinned fingerprints and when it was last presented) with their `host_keys_total` (§7.11.7); they are accepted or dismissed through the server's host key endpoints (§13.2). `POST /api/admin/needs-attention/check` queues a check (`202`). `POST /api/admin/needs-attention/{id}/adopt` takes `owner`, `template`, `name` and `region` and answers the new server (`201`); `POST .../{id}/destroy` queues the destroy job (`202`); `POST .../{id}/remove` answers the removed server; `POST .../{id}/relink` takes `instance_id` and answers the server. The list also carries the stopped servers held by unpushed sync home changes whose system terminate was skipped (`held_servers`, §7.9.5, at most 100, each with its server, the skipped terminate's reason and `held_since`), the stuck cleanup jobs (`stuck_jobs`, §7.34.2, each with its id, kind, state, attempts, error, the provider it waits for, its next try, when it became stuck, and its server or, for a `reconcile.destroy`, its instance and provider) the degraded providers' names (`degraded_providers`, §7.34.4), whether the pool budget is spent while a pool is on (`pool_budget_exhausted`) and the warm pools that can't fill (`failing_pools`, §7.5); `POST /api/admin/needs-attention/jobs/{id}/retry` runs a stuck job now (`204`, `409 conflict` for one running or no longer stuck). These take admin-scope tokens; the page's forms need a browser session.

Key rotation (§8.7.4): `GET /api/admin/keys` lists every generation of the SSH CA, the TLS CA and the OIDC key, retired ones included, with its state, fingerprint and the times of its steps, `activate_at` and `retire_at` saying when its next step is allowed; `POST /api/admin/keys/{name}/rotate` (`name` is `ssh-ca`, `tls-ca` or `oidc`) publishes a next key, answering `201` with it, `409 rotation_in_progress` while a rotation runs and `400 immediate_not_allowed` for `{"immediate": true}` on the TLS CA; `POST /api/admin/keys/{name}/activate` and `POST /api/admin/keys/{name}/retire` take the next steps, answering `200` with the key, `409 too_early` with `details.allowed_at` before the step is allowed, and `409 no_next_key` or `409 no_retiring_key` when there is nothing to step; a published SSH CA generation carries its `public_key`, and the answer to a step that moves the SSH CA's signing to a new key carries a `warning` about agentless hosts; `DELETE /api/admin/keys/{name}/next` cancels a key before it signs (`404 no_next_key` when there is none). They take admin-scope tokens, so the `tidepool keys` commands use them.

The audit log (§7.27): `GET /api/admin/audit` (`q`, `from`, `to`, `cursor`, `limit`; a query that doesn't parse answers `400 invalid_query` with `details.column`), `GET /api/admin/audit/export` (CSV, the same filters, `409` while another export runs) and `POST /api/admin/audit/purge` (`application/json` only, otherwise `415`: `{"confirm": "purge", "reason": "...", "q": "...", "from": ..., "to": ..., "dry_run": true}` answers the number that match, and the same body with `"expected_count": n` instead of `dry_run` purges, answering the numbers matched and deleted, or `409` when `n` entries no longer match).

### 13.9 Jobs (non-interactive)

| Method and path             | Purpose                                                                 |
| --------------------------- | ----------------------------------------------------------------------- |
| `POST /api/jobs`            | Start: `template`, `region`, `command`, `artifact_path`, `keep_on_failure`. |
| `GET /api/jobs/{id}`        | Status, exit code, artifacts. (Also reports internal job progress, §13.1.) |
| `GET /api/jobs/{id}/output` | Stream output (SSE).                                                     |

### 13.10 Webhook deliveries

`POST` to configured URLs with headers `Tidepool-Event`, `Tidepool-Timestamp` and `Tidepool-Signature` (§7.32), and a JSON body `{"event": "...", "at": "...", "data": {...}}`.

### 13.11 Event streams

- `GET /api/events` (SSE): the activity feed for the caller.
- `GET /api/vms/{id}/stream` (SSE): a server's state, timers and progress log: a `state` event with the server (the `VM` schema) each time its state changes, a `warning` event (the `VMWarningEvent` schema) each time its pending warning (§7.22) is sent or ends, with no `warning` when it ended, and a `progress` event with each line of its progress log (the `VMEvent` schema) once it is stored. Its access is `GET /api/vms/{id}`'s, checked when it opens: a server the caller can't see answers `404`. A client reads the server and its log first and then follows the stream, telling the lines it has by the set of their ids (a line may arrive after one with a higher id) and putting each in id order, and reads them again after a `reset`. The stream ends when the access it was opened with goes, as `/api/events` does: on sign-out, a revoked token, a changed role, groups or permission sets, and the session's or token's expiry. Its streams count toward the caller's 16, shared with `/api/events` and the servers pages' streams.

Each event has an opaque `id`. A client that reconnects sends the last one in `Last-Event-ID` (browsers do this themselves), or in an `after` query parameter, and gets the events it missed first, from the last 8,192 the server keeps (activity entries and servers' progress lines share them). When those can't be replayed (the server restarted, or the client was away too long) the stream starts with a `reset` event, and the client reloads what it shows. Streams ask for a 3-second `retry`, write a comment every 25 seconds while idle, and end after an hour, so the client reconnects and is checked again. They drop a client that falls 64 events behind or whose writes don't finish within three heartbeats (it reconnects and resumes), and end when the server shuts down. A user (or, without sign-in, a client address) may have 16 streams open and the server 512; more are refused with `429` or `503`. A HEAD request gets the headers alone. On `/api/events`, each `activity` event's data is the entry as JSON (the `ActivityEntry` schema), and `who` (`mine` or `all`) and `kind` filter it as on the home page.

### 13.12 Agent, OIDC and state backend endpoints

The `/agent/join`, `/agent/renew`, `/agent/tunnel`, `/agent/bootstrap`, `/agent/home-seed`, `/agent/heartbeat`, `/agent/sessions`, `/agent/recordings`, `/agent/sync` and `/agent/identity-token` endpoints, and `/agent/enroll` (§13.13), are served on the agent listener (`server.agent_listen`, §7.4.4), not on `server.http_listen`, as is `/agent/binary`, and every answer there names the control server's version in `Tidepool-Version` (§7.6.4); `/agent/download` and the OIDC discovery endpoints are on the main listener, since cloud-init and secret stores reach them without the agent's CA.

| Method and path                                  | Auth          | Purpose                                         |
| ------------------------------------------------ | ------------- | ----------------------------------------------- |
| `GET /agent/download?arch=`                      | none          | Agent binary for cloud-init install (§7.6.4).   |
| `GET /agent/binary?arch=`                        | mTLS          | The same binary, for an agent upgrading itself (§7.6.4). |
| `POST /agent/join`                               | join token    | Exchange a server's join token and a certificate request for an mTLS certificate (§7.4.4). |
| `POST /agent/renew`                              | mTLS          | Renew the certificate with a new certificate request; revokes the one renewed (§7.4.4). |
| `GET /agent/tunnel` (WebSocket)                  | mTLS          | The tunnel (§7.6.2).                            |
| `GET /agent/bootstrap`                           | mTLS          | The server's bootstrap plan (§7.4.1): the run and its steps, the owner's account and principal, the SSH CA's keys sshd trusts and the TLS CA bundle (§8.7.4), the setup script, a network home's scripts and settings, the server's home mode and, once it is claimed, the owner's home credentials (`network_home`, §7.9.6, §7.9.6.1), the retries, the heartbeat's interval and signals (§7.6.3), and the offline grace and action (`offline`, §7.6.6). A host's agent gets `403 not_a_server`, an agent of no server, or of one terminating or terminated, `404 unknown_server`. |
| `GET /agent/home-seed`                           | mTLS          | The owner's home seed (§7.9.2.1): the template version's home files and then the owner's, rendered, and the owner's archives (id, name, size, SHA-256), oldest first. `GET /agent/home-seed/archives/{id}` streams an archive's bytes, at most 2 at once per agent (`429 too_many_downloads`). A host's agent gets `403 not_a_server`, an agent of no live server with an owner `404 unknown_server`. |
| `POST /agent/heartbeat`                          | mTLS          | Activity, health, version, sshd host keys (§7.11.7), for `private_network` servers; tunnel agents send heartbeats over the tunnel (§7.6.3). |
| `POST /agent/sessions`                           | mTLS          | Report a direct session's start (§7.12): its agent id, kind, login, terminal, command, start, client address and key fingerprint, answering the session's id and how much of its recording the control server has. A host's agent gets `403 not_a_server`, a report that isn't valid for the server `400 bad_request`, a server that's gone `404 unknown_server`, more than 256 open `429 too_many_sessions`, and more than a burst of 64 starts and ends, then one each 250 ms, `429 rate_limited` with a `Retry-After`. |
| `POST /agent/sessions/{id}/end`                  | mTLS          | Report a direct session's end: when, why, exit status, bytes, files, and the recording's size and SHA-256. A session of another server, or a gateway session, answers `404 unknown_session`, one that ended `409 session_ended`. Ends share the starts' rate limit (`429 rate_limited`). |
| `POST /agent/recordings/{session}?offset=`       | mTLS          | Append a piece of up to 1 MiB (`application/octet-stream`) to a direct session's recording where it ends, answering its size; another offset gets `409 offset_mismatch` with the size, a template that doesn't record `409 not_recorded`, past 1 GiB `413 recording_too_large`, past 2 pieces at once or the budget (§7.12) `429 rate_limited`. |
| `POST /agent/sync/lease`                         | mTLS          | Read the server's role in its sync home's write lease, or take it as its restore begins (§7.9.5). A server whose home isn't a sync home answers `409 not_sync`. |
| `POST /agent/sync/presign`                       | mTLS          | Presigned object storage URLs on the owner's sync home prefix (§7.9.5): `409 not_lease_holder` for a write without the lease, `409 sync_limit` or `409 quota_exceeded` past a limit. |
| `POST /agent/sync/report`                        | mTLS          | Report a sync home restore or push: its outcome, counts and the files it left out (§7.9.5). |
| `POST /agent/identity-token`                     | mTLS          | Get an OIDC identity token for a secret store: `{"store": "<name>"}`, answering the token and its expiry (§7.19.3). A host's agent gets `403 not_a_server`, an unknown server `404 unknown_server`, an unknown store or one the server doesn't use `404 unknown_store`, more than 30 tokens a minute `429 rate_limited`, an empty `public_url` `503 issuer_unset`. |
| `GET /.well-known/openid-configuration`, `/oidc/jwks` | none     | OIDC discovery for secret stores.               |
| `GET/POST/DELETE/LOCK/UNLOCK /tofu/state/{key}`  | per-run basic | OpenTofu `http` backend, on a loopback listener of its own (§7.33.1). |

### 13.13 Registered hosts and access

| Method and path                                   | Purpose                                                         |
| ------------------------------------------------- | --------------------------------------------------------------- |
| `GET /api/hosts`, `GET /api/hosts/{id}`           | List and show hosts the caller can see, with labels, profile, mode, health and the caller's grants. |
| `POST /api/hosts`                                 | Register an agentless host: name, address, profile, labels, and optionally a host key or `known_hosts` line (`host_key`) and a relay selector (`relay_selector`). |
| `PATCH /api/hosts/{id}/labels`                    | Edit enrollment and UI labels (agent labels are read-only).     |
| `POST /api/hosts/{id}/deregister`                 | Deregister and clean up (§7.35.11).                             |
| `POST /api/host-join-tokens`                      | Create a host join token: profile, labels.                      |
| `GET/POST /api/access-requests`                   | List and create requests: host or label selector, login, sudo, duration, reason. |
| `POST /api/access-requests/{id}/approve`, `/deny`, `/cancel` | Decide or cancel.                                    |
| `GET /api/access-grants`, `DELETE /api/access-grants/{id}` | List grants; revoke one early.                          |
| `POST /api/breakglass`                            | Self-grant: host or label selector, login, sudo, duration, reason. |
| `GET /api/admin/breakglass-reviews`, `POST .../{id}` | List and complete reviews.                                   |
| `/api/admin/host-profiles`                        | List, create, publish versions.                                 |
| `POST /agent/enroll`                              | Host join token in exchange for an mTLS certificate.            |
| `GET /api/hosts/{id}/host-keys`                   | The host's pinned SSH host keys and any pending or changed key, with fingerprints (§7.11.7). |
| `POST /api/hosts/{id}/host-keys`                  | Admin: pin a pasted host key or `known_hosts` line.             |
| `POST /api/admin/hosts/{id}/host-keys/{key_id}/accept` | Admin: accept a pending or changed key as pinned (audited).  |
| `PATCH /api/admin/hosts/{id}`                     | Admin: change an agentless host's profile, address or relay selector (audited). |
| `PUT/DELETE /api/admin/hosts/{id}/relay`          | Admin: mark an agent-enrolled host as a relay, or unmark it. `DELETE` and `PATCH` answer the hosts left unreachable unless `confirm` is set (§7.35.12). |
| `GET/POST /api/admin/discovery-sources`           | List and create discovery sources (§7.35.13); declared ones are listed first, read-only. |
| `GET/PATCH/DELETE /api/admin/discovery-sources/{id}` | Show, change or delete one (`409 config_managed` for a declared source). |
| `POST /api/admin/discovery-sources/{id}/run`      | Run a source now. `GET .../runs` lists its runs with their counts and errors. |

A host's response includes its host key state (`pinned`, `pending` or `changed`), and for an agentless host its relay and the relay's health, its source when discovered, and whether it is gone. Profiles' `injected_credentials` list the login and ref names and never a value.

### 13.14 Health and metrics

`GET /healthz` returns `200` when the database, gateway and HTTP server are up, and `503` otherwise. It needs no authentication, so its body, `{"status": "ok", "checks": {"database": "ok"}}`, gives only `ok` or `failing` for each check; why a check fails is only in the server log. Each subsystem adds its check as it arrives (the gateway with M6).

`GET /metrics` is Prometheus format (§7.32), with route patterns, never raw paths, as labels. It is served only on `server.metrics_listen` (default `127.0.0.1:9464`), never on `server.http_listen`, and needs no authentication: since the container runs with host networking, the default keeps it on the host's loopback, and an operator who wants Prometheus to scrape it from elsewhere sets an address and limits who can reach it. `off` serves no metrics.

## 14. Web UI sketches

### 14.1 Top bar (all views)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ ◉ tidepool  Activity  Servers  Sessions  Hosts  Access  Admin  [+ New server] ◐ jose ▾ │
└──────────────────────────────────────────────────────────────────────────┘
```

◐ cycles the theme (Auto, Light, Dark). Below tablet width the links, Account and the theme switch move into a menu that slides in from the right below the bar, and "+ New server" stays visible.

### 14.2 Activity feed (`GET /`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ My servers   3 of 3 used · 120 of 500G storage        [Show all servers] │
│ ┌──────────────────────┐ ┌──────────────────────┐ ┌──────────────────────┐│
│ │ brave-otter ● running│ │ calm-heron  ● paused │ │ quick-lynx ● stopped ││
│ │ go-dev · nyc3        │ │ go-dev · nyc3        │ │ py-gpu · sfo3        ││
│ │ [idle 52m][life 21h] │ │ [paused until 18:00] │ │ [stopped 44m ago]    ││
│ │ [Connect] [Pause]    │ │ [Connect] [Resume]   │ │ [Start]              ││
│ └──────────────────────┘ └──────────────────────┘ └──────────────────────┘│
│ [+ New server from a template]                                           │
├──────────────────────────────────────────────────────────────────────────┤
│ Activity                                    [Mine ▾] [All events ▾]      │
│ 10:42  brave-otter  running  go-dev v7                                   │
│ 10:41  brave-otter  setup: dotfiles done                                 │
│ 10:39  brave-otter  claimed from pool                                    │
│ 10:31  calm-heron   ssh session ended  1h2m                              │
│ 10:15  calm-heron   paused until 18:00  by ana                           │
│ 09:57  quick-lynx   warning: stopping in 1m                              │
│ 09:02  job 4f1c     make test  passed in 6m                              │
└──────────────────────────────────────────────────────────────────────────┘
```

Your servers come first as cards, with quota use and a tile to start a new server; the feed sits below, filtered by whose activity and by kind (sessions, lifecycle, jobs). Entries arrive live. On phones the cards become a sideways strip above the feed.

The cards are the user's own servers that aren't terminated, newest first, at most 12, with "Show all servers" opening the list (§14.13). The line beside the heading counts the servers ("3 servers"), or, when concurrent servers is limited, says how many of the limit are in use ("2 of 3 servers in use"), followed by the month's server hours of a capped limit and the month's estimated cost when it is known or capped. A create or start with quota warnings shows them above the cards or on the server's page, and one a quota refused says which quota. A card's chips show how long until the idle and lifetime actions run (`idle 52m`, `life 21h`), and a paused server's amber chip its expiry and who set it (`paused until 18:00 by ana`); the warning colors come with M7.3. Until Connect and the card's Pause button arrive a running card offers Stop and a stopped one Start, with how long ago it stopped. A card's action the server's state doesn't allow comes back to this page, which says above the cards which action on which server was refused. The cards reload live; when the session has ended meanwhile, the reload is refused and the cards stay as they were rather than show none.

### 14.3 Server detail (`GET /vms/{id}`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ brave-otter   ● running   go-dev v7 · DigitalOcean nyc3 · amd64          │
│ [Open web terminal] [Copy ssh command] [More connect options ▾]          │
│                                                        [Stop] [Terminate]│
├─────────────────────────────────────────────┬────────────────────────────┤
│ Sessions                     All recordings │ Timers                     │
│  ● jose  ssh  gateway  10:43-now [Watch][Join]│ Idle     [52m left] then stop│
│    ana   web  gateway  09:12-09:40    [Play]│ Lifetime [21h left] then   │
│ Previews                                    │          terminate         │
│  3000  https://3000-brave-otter-jose...  [⋯]│ [Pause ▾] [Extend]         │
│  [+ Add preview]                            │ Details                    │
│ Storage                                     │  owner, template, provider,│
│  home  block 20G  attached                  │  created, recording, cost  │
│  data  /workspace 50G  [Snapshot] [Grow]    │ Shared with                │
│ Progress                     ready in 57s   │  ana (connect) [Share]     │
│  ✓ provision ✓ agent joined ✓ volumes ...   │                            │
└─────────────────────────────────────────────┴────────────────────────────┘
```

One page rather than tabs: sessions, previews, storage and the live progress log stack in the main column, and timers, details and sharing sit in a side column. "More connect options" offers the copyable `mosh` command and the ssh_config snippet. On phones the side column moves under the header and the actions become a two-by-two grid.

Each section and button joins the page with its feature; until then the page has the header with Stop (running or bootstrapping), Start (stopped), Open web terminal (the owner's servers, any state but terminating and terminated; §7.14) and Terminate (any state but terminating and terminated, confirmed first), a failed server's error, the progress log, the timers card and the details (owner, template, provider, region, arch, created, instance, addresses and id). The timers card shows how long until the idle and lifetime actions run and what they do, how far the lifetime was extended, and the pause in force with its expiry, who set it, and whether it was an admin's override or holds only the idle timer. Below them it has a Pause form (a duration, empty for as long as is allowed; Change pause while paused), Resume timers while paused, and an Extend form (a duration) once the server's lifetime has begun, each as the template and the server's state allow, with a hint of the template's limits. A terminated server, or one whose template is gone, has no timers card. A pending warning (§7.22) shows as a banner above the columns, also on the server's home card, saying what runs and when (`Stops for being idle in 15 minutes, at 13:00`), with a Pause button before an idle action or a pause's end, and before a lifetime action when a pause holds the lifetime, and an Extend button before a lifetime action, extending by an hour or what `extend.max_total` leaves when that is less, each only where the viewer may and the template allows; an admin's override stays with the timers card's forms. The timer's chip turns amber once warned and red in its last minute. A `warning` event on the server's stream reloads the panel, and on the servers' stream the home page's cards. An admin's forms show also where the template turns pausing or extending off, and say the admin may go past the limits as an override. A refused pause or extension shows why on the page, with its form marked; pauses and extensions add a line to the progress log and reload the page. The progress log is one line per event: a check for a line that has a later one, a cross for a failed one, a pulsing dot on the last line while the server is in a transitional state, the time until the next line, and "ready in" once running, from the create or from the start after the last stop. A server the caller can't see answers `404`, as in the API.

When an action's new state leaves out the pressed button, focus moves to the server's name. An action the state doesn't allow says which action was refused (`?refused=start`, `stop` or `terminate` after a plain form), and the message stays through live reloads until the next action. After a live reload a status region announces the state and the first line of the progress log's last line, cut to 160 characters, so a provider's error isn't read out with its whole output. The page follows the server's stream (§13.11) from where its log was read: a progress line is appended to the log without a reload (the line before it gets its check and the time until the new one), the status region announces the new line the same short way, and focus stays where it was; a state change or a `reset` reloads the panel, which keeps the lines the stream sent.

### 14.4 Session player and live view (`GET /sessions/{id}`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ jose on brave-otter · ssh via gateway · 10:43-11:05 · output+input       │
│ [Download .cast] [Export bundle] [Legal hold]                            │
├──────────────────────────────────────────────────────────────────────────┤
│ ┌──────────────────────────────────────────────────────────────────────┐ │
│ │ $ go test ./...                                                      │ │
│ │ ok   example.com/api   1.2s                                          │ │
│ │ ...                                                                  │ │
│ └──────────────────────────────────────────────────────────────────────┘ │
│ ▶ ━━━━━━━━━━●━━━━━━━━━━━━━━━━━━━━━  04:12 / 22:03   1x ▾                 │
│    ▲ ana joined (view)   ▲ warning 15m                                   │
│ Search in session: [ go test           ]  3 hits ‹ ›                     │
└──────────────────────────────────────────────────────────────────────────┘
```

For a live session the timeline is replaced by "Live", with Watch and Join (read-only or read-write) as the viewer's permissions allow.

Export bundle, Legal hold, search in the session and live view are added with their features (§7.16, §7.17, §7.30); until then the page has the header, Download .cast and the player, and a session that wasn't recorded or is still running says so in place of the player. A file transfer lists its files (path, direction, size and outcome, with the error of a failed one) in a Files card, in place of the player, or below it when it was recorded, and says when the list is incomplete or past 1000 files. A server's detail page (§14.3) lists its 10 latest sessions the viewer can see, each linking to its player.

### 14.5 Template editor (`GET /admin/templates/{id}`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Template: go-dev   v7 (published)   [Test provision] [Publish v8]        │
├──────────────────────────────────────────────────────────────────────────┤
│ Infra      Provider [DigitalOcean (module) ▾] Image [tidepool-go ▾]      │
│            Size [s-4vcpu-8gb ▾] Arch [amd64] Regions [nyc3, sfo3]        │
│ Lifecycle  Idle [1h] → [stop ▾]   Lifetime [24h] → [terminate ▾]         │
│            Signals [✓ sessions ✓ input ✓ agent load ✓ previews]          │
│ Pause      [✓ allowed] longest [24h] most in all [7d] [✓ holds lifetime] │
│ Extend     [✓ allowed] most in all [24h]                                 │
│ Storage    Home [block ▾] second server [refuse ▾]  Data [50G] [/workspace]│
│ Home seed  [files ▾]  Home files (4) [Edit]   [ ] users may seed from snapshots│
│ Network    [private ▾] direct access [ ] reachability [tunnel ▾]         │
│ Recording  [output ▾]  ⚠ output+input also captures typed secrets         │
│            Retention archive [7d] local [30d] archive [1y]  (floor 90d)  │
│ Previews   access [owner's choice ▾] rate [100/s burst 200]              │
│ Pool       [schedule ▾] weekdays 08-18: 3, otherwise 0; max age [24h]    │
│ ...                                                                      │
│ Fields marked ↺ inherit from global defaults.                            │
└──────────────────────────────────────────────────────────────────────────┘
```

Publishing opens a dialog with "Apply policy changes to running servers" (off by default) and the list of fields that changed.

Provider options (§7.2) are a text field below Infra, one `name=value` per line; the editor sorts them by name, ignores blank lines, and shows a problem with an option on the field, naming the option.

Every field shows the value in effect. A field the current version doesn't set inherits and is marked ↺; editing it sets it, and its "↺ default" button makes it inherit again. The header counts the unpublished changes from the published version, the page warns before leaving with any, and fields that don't validate are shown with their problem, keeping the draft. The page posts the version it was loaded from; when someone published since, the draft is shown again with a link to the current version instead of being published. The editor also renames the template, lists its versions, and deletes a database template. `GET /admin/templates` lists the templates and `GET /admin/templates/new` creates one. A declared template is shown read-only.

### 14.6 Fleet, quotas and needs attention (`GET /admin/fleet`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Fleet   [All states ▾] [All templates ▾]        Pool budget: $41 / month │
├──────────────────────────────────────────────────────────────────────────┤
│ Server        Owner  Template  State      Idle   Life  Est. $/mo  Agent  │
│ brave-otter   jose   go-dev    running    52m    21h   $24        ✓      │
│ calm-heron    ana    go-dev    paused     -      -     $24        ✓      │
│ old-crow      lee    py-gpu    running    3h     40h   $310       ⚠ missing│
├──────────────────────────────────────────────────────────────────────────┤
│ Quotas        Servers  Storage   Hours   Est. cost                        │
│ jose          2 / 3    120/500G  -       $48                              │
│ lee           1 / 3    80/500G   -       $310                             │
├──────────────────────────────────────────────────────────────────────────┤
│ Needs attention (5)                                                      │
│ orphan droplet 3829 (labels: vm 7a2c, terminated)   [Adopt] [Destroy]    │
│ break-glass review: lee on db-1 (2026-12-15 03:12)  [Review]             │
│ host key changed: legacy-9  SHA256:Qx1… → SHA256:7bV…  [Accept] [Deregister]│
│ host key to accept: web-12 (discovered)  SHA256:k3F…   [Accept]          │
│ cleanup: detach vol-91 failing 3h                   [Retry] [Details]    │
└──────────────────────────────────────────────────────────────────────────┘
```

The fleet page is in the admin sidebar (§14.11). Its servers table lists the newest 500 servers that aren't terminated, with owner, template, state, the estimated run rate a month (the provider's hourly estimate over 730 hours, `-` when none was reported) and when the agent was last seen; the filters and the idle and life columns join it with their features (§7.6). A warm pools card shows what unclaimed pool servers cost this month against the pool budget, flags a spent budget and links to the warm pools page (§7.5).

The warm pools page, `GET /admin/pools`, is in the admin sidebar (§14.11). A pool budget card shows what unclaimed pool servers cost this month (UTC) against the budget, with a meter, and a notice when it is spent. The pools table lists each template's pool that is on or still has servers: its template (linking to its editor), mode (with a schedule's time zone), region, target now (and the most a schedule keeps), ready and booting servers, the oldest ready server's age against the max age, its cost this month and its state (ready, filling, draining once turned off, or can't fill with its failures in a row and last error). A pool servers table lists the unclaimed servers with their template version, state, age and when their agent was last seen. The quotas table shows each user's concurrent servers, storage, server hours and estimated cost this month against their limits, and a table below shows each template's hours and estimated cost this month. The quota settings card lists the defaults from the configuration file and every user and group setting, each with Remove (asks first), and a form sets a quota for a user or a group by name, with its limit and action.

The needs attention list is also a page of its own, `GET /admin/needs-attention`, in the admin sidebar (§14.11). A notice says when the warm pool budget is spent while a pool is on, and a card lists the warm pools that can't fill with their failures in a row, last error and when the last one failed (§7.5). It lists reconciliation's items (§7.1.4), the oldest 500 with the total, and a "Check now" button: an orphan instance with its state and labels, and Adopt (owner, template, name and region) and Destroy (asks first), both only for an instance with an id; an orphan row with a link to the server, Re-link (an orphan instance id of the same provider, suggested from the list) and Remove (asks first); and a state mismatch with both states and no action. Above them, a host keys card lists the SSH host keys that wait for an admin (§7.11.7), the oldest 500 with the total: "host key to accept" for a server whose agent hasn't reported its keys and "host key changed" with the pinned fingerprints otherwise, the presented fingerprint and algorithm, when it was last presented, a note recommending checking the fingerprint on the server (for example `ssh-keygen -lf` from its console) before accepting, and Accept and Dismiss, each asking first. Below the items, each provider's last check shows when it ran and whether the list failed or the provider has no `list` mode. At the top, a notice names the degraded providers (§7.34.4), and a "Stuck cleanups" card lists the stuck jobs (§7.34.2) with their server or instance, last error, attempts, when they became stuck and their next try or the provider they wait for, each with "Retry now" unless it is running. A "Held servers" card lists the stopped servers holding unpushed sync home changes whose idle, lifetime or quota terminate was skipped (§7.9.5), with their owner, the reason and since when, each with "Start" and "Force terminate".

### 14.7 Hosts (`GET /hosts`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Hosts   [env=prod ×] [+ filter]                 [Enroll host] [Requests] │
├──────────────────────────────────────────────────────────────────────────┤
│ Host     Labels                    Profile    Mode       Health  Access   │
│ db-1     env=prod team=api os=deb  prod-strict agent     ✓       [Request]│
│ api-3    env=prod team=api         prod-strict agent     ✓       deploy 2h│
│                                                                  [Connect ▾]│
│ legacy-9 env=prod team=billing     legacy     agentless  ✓       [Request]│
│ ci-2     env=ci                    default    agent      ⚠ unreachable    │
│ edge-1   env=prod site=dc1         dc-legacy  agentless  ⚠ key changed     │
│ edge-2   env=prod site=dc1         dc-legacy  agentless  ⚠ relay down      │
│                                    ↳ via dc1-relay (⚠ injected credentials) │
│ dc1-relay site=dc1                 default    agent ⇄ relay  ✓  2 hosts   │
└──────────────────────────────────────────────────────────────────────────┘
```

Agentless hosts are marked as such everywhere they appear, with the relay they use and its health, a mark for hosts that use injected credentials (as stores with a stored credential are marked, §7.19.4), and "discovered" and "gone" for hosts of a discovery source. A relay shows how many hosts are assigned to it. "Register host" (agentless) asks for the address, the profile and the host key to paste, and recommends pasting over accepting the key on first connection. "Enroll host" shows a join token and the one-line install command for the profiles and labels the user may enroll.

### 14.8 Access requests (`GET /access`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Request access                                                           │
│ Target   (•) host [db-1      ▾]   ( ) hosts matching [env=prod team=api] │
│ Login    [deploy ▾]   [ ] sudo        Duration [2h ▾] (max 8h)           │
│ Reason   [investigating replication lag, INC-412                    ]    │
│ Needs 1 approval from: admins or team=api approvers      [Send request]  │
├──────────────────────────────────────────────────────────────────────────┤
│ To approve (1)                                                           │
│ ana → deploy on api-3, 2h: "deploy hotfix" 4m ago    [Approve] [Deny]    │
├──────────────────────────────────────────────────────────────────────────┤
│ My requests and grants                                                   │
│ deploy on api-3   granted by lee   expires 12:40   [Revoke]              │
│ root on db-1      pending (0/1)                    [Cancel]              │
└──────────────────────────────────────────────────────────────────────────┘
```

Users with the break-glass permission on a profile that allows it see a "Break glass" button, which asks for a reason and warns that admins will be alerted.

### 14.9 Host profile editor (`GET /admin/host-profiles/{id}`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Host profile: prod-strict   v3 (published)                 [Publish v4]  │
├──────────────────────────────────────────────────────────────────────────┤
│ Enforcement  [gateway only ▾]     Login mode [both ▾]  [✓] sudo allowed   │
│ Recording    [output+input ▾]                                            │
│ Access       [ ] standing access allowed (JIT required for every session) │
│ JIT          max [8h]  approvers [✓ admins ✓ label approvers]  needs [2 ▾]│
│ Break-glass  [✓] allowed  (alerts admins; review required)               │
│ On expiry    [end session ▾] (warn at 5m and 1m)                          │
│ Relay        agentless hosts reach through hosts labelled [site=dc1]     │
│ Credentials  ⚠ inject for logins: [deploy → ref db-deploy-key (key) ▾] [+]│
│ Recording    retention archive [7d] local [30d] archive [1y]             │
│ Previews, secrets, jobs, session limits ...                              │
│ Fields marked ↺ inherit from host defaults.                              │
└──────────────────────────────────────────────────────────────────────────┘
```

### 14.10 Account (`GET /account`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Account                                                                  │
│ Profile   SSH keys   API tokens   Password                               │
├──────────────────────────────────────────────────────────────────────────┤
│ Create a token                                                           │
│ Name        [laptop CLI                ]                                 │
│ Scope       (•) read  ( ) vm_control  ( ) admin                          │
│ Expires in  [30] days (1 to 365)                                         │
│ Servers     [brave-otter calm-heron    ] (optional)       [Create token] │
├──────────────────────────────────────────────────────────────────────────┤
│ Your tokens                                                     2 of 100 │
│ deploy  tp_7ad0b388…  vm_control  brave-otter  Dec 22  never    [Revoke] │
│ laptop  tp_229e704d…  read        all          Jan 16  5m ago   [Revoke] │
└──────────────────────────────────────────────────────────────────────────┘
```

Each tab is its own page: Profile (`/account`: display name, email, home excludes one a line (§7.9.5), and the username and role), SSH keys (`/account/keys`: add a key, list keys with their type, SHA256 fingerprint and date, delete), API tokens (`/account/tokens`) and Password (`/account/password`, not shown to proxy users). A new token's value is shown once, above the form, with a Copy button, and is taken off the page as the page is left. The admin scope is offered only to a user whose stored role is admin, and the servers field is off while it is picked. Expiry is a number of days with no default. The other account settings of §7.24 (dotfiles, home files, snapshots, default template and region, presets and notification channels) get their own tabs with their features. A form's notice or error shows above the cards and keeps what was typed, and a form post without a session goes to the sign-in page and back. On phones the tabs scroll sideways, form rows stack and each table row becomes a card of its own.

### 14.11 Admin pages (`GET /admin/users`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ ADMIN            │ Users / vera                                          │
│ Users          ▌ ├───────────────────────────────────────────────────────┤
│ Invites          │ Account            vera  Vera Ng  password  UID 10001 │
│ Groups           │ Role   (•) developer  ( ) admin           [Save role] │
│ Permission sets  │ Disabling ends sessions and revokes tokens [Disable]  │
│ Templates        │                                                       │
│ Providers        │                                                       │
│ Warm pools       │                                                       │
│ Fleet            │                                                       │
│ Needs attention  ├───────────────────────────────────────────────────────┤
│ Audit log        │ Groups and permission sets                            │
│                  │ Groups    platform                                    │
│                  │ Assigned  co-owner [Unassign]   [viewer ▾] [Assign]   │
│                  ├───────────────────────────────────────────────────────┤
│                  │ API tokens  (read or vm_control, for vera)  1 of 100  │
│                  │ ci  tp_7ad0b388…  vm_control  Jan 16  never [Revoke]  │
└──────────────────────────────────────────────────────────────────────────┘
```

A sidebar lists Users, Invites, Groups, Permission sets, Templates (the template pages of §14.5, which share the sidebar) and Audit log, with the current page highlighted, and the page sits beside it; the fleet and the other admin pages of §7.24 join the sidebar with their features. Users (`/admin/users`) lists everyone by name, a page at a time, and each user's page shows their account, role and state (neither the admin's own account nor the last enabled admin can be demoted or disabled), groups, assigned and inherited permission sets with what they allow, API tokens (creating a `read` or `vm_control` token for them, shown once, and revoking), and their SSH keys, which an admin can remove (those added while the account was linked to a proxy identity, since unlinked, are marked with a hint to review them). Invites (`/admin/invites`) makes an invite for a role (admin only for an admin by stored role), lasting 1 to 30 days (7 by default), shows its link once with a Copy button, and lists and revokes the pending ones. Groups (`/admin/groups`) lists and makes groups; a group's page edits its name, description and proxy link, adds members by username and removes them, assigns and unassigns permission sets, and deletes it. Permission sets (`/admin/permission-sets`) lists the sets, the configuration file's first, and makes one; a set's page is its editor (templates as a checkbox each, by name, plus any template, where a deleted template the set gives is shown unchecked, granting nothing, and a hidden one the set gives stays checked; grantable sets as names separated by commas; server actions and the other flags as checkboxes; recordings as choices; and host logins, access approvals and host enrollment as YAML or JSON), who it is assigned to with assign and unassign, and delete. A set the configuration file declares is shown read-only, and a database set it hides can only be deleted. The audit log (`/admin/audit`) searches with the query language and a UTC range, newest first, with each entry's details on demand and older entries a page at a time, exports the search as CSV, and purges it: a count of the matching entries first, then the reason, "purge" typed to confirm and that count, as the API's dry run and `expected_count`. Forms behave as on the account pages (§14.10). Below tablet width the sidebar becomes a menu button above the page that opens the links; on phones form rows stack and each table row becomes a card of its own.

### 14.12 Discovery sources (`GET /admin/discovery-sources`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Discovery sources                                          [New source]  │
├──────────────────────────────────────────────────────────────────────────┤
│ Source      Provider  Filter          Profile  Schedule  Last run         │
│ aws-legacy  aws       Role=legacy     legacy   1h        12:00 ✓ 14 found │
│             +2 −0 (1 gone)  Labels env←Environment team←Team  via site=dc1│
│ gcp-batch   gcp       team=data       default  6h        06:00 ⚠ failed   │
│ (declared in the configuration file: read-only)         [Run now] [Edit]  │
└──────────────────────────────────────────────────────────────────────────┘
```

The page lists the sources, the configuration file's first and read-only, with each one's last run, its counts and any error, and a run history on the source's page. A source's form takes the provider (among those that support discovery), the tag filter, the host profile, the label mapping, the optional relay selector and the schedule.

### 14.13 Servers (`GET /vms`)

```
┌──────────────────────────────────────────────────────────────────────────┐
│ Servers                                   [All ▾] [All but terminated ▾] │
├──────────────────────────────────────────────────────────────────────────┤
│ Server       Owner  Template    Region  State           Created          │
│ brave-otter  jose   go-dev v7   nyc3    ● running       Dec 18, 2026     │
│ calm-heron   ana    go-dev v7   nyc3    ● bootstrapping Dec 18, 2026     │
│ quick-lynx   jose   py-gpu v2   sfo3    ● stopped       Dec 17, 2026     │
│                              [Load more]                                 │
└──────────────────────────────────────────────────────────────────────────┘
```

The servers the caller sees, newest first, 50 at a time with "Load more", in the table style of the fleet page. The state filter leaves terminated servers out unless asked for them. Admins acting as admins get a Mine and All filter, starting on Mine, and the Owner column under All. On phones each row becomes a card of its own.

## 15. Deployment

### 15.1 Overview

Tidepool runs as one Docker container on its own server, with host networking so the SSH port, the mosh UDP range and the HTTP port are reachable directly. Everything it keeps is under one volume mounted at `/data`.

### 15.2 Running the container

```sh
docker run -d --name tidepool \
  --network host \
  --restart unless-stopped \
  -v /var/lib/tidepool:/data \
  -e TIDEPOOL_SERVER_PUBLIC_URL=https://tidepool.example.com \
  -e TIDEPOOL_USERS_PREVIEW_DOMAIN=preview.example.com \
  -e TIDEPOOL_AUTH_BOOTSTRAP_ADMIN=admin \
  ghcr.io/josegonzalez/tidepool:latest
```

The admin's temporary password is in the log of the first start (`docker logs tidepool`, the line `auth: bootstrap admin ready with a temporary password`); sign in with it and choose your own.

Provider credentials are passed as environment variables or files under `/data/providers`, as each provider example documents. The image includes `tofu`, `mosh-server`, and, for the Docker example provider (§7.3.5), the `docker` CLI, `jq` and the `ssh` client, and the agent binaries for both architectures under `/usr/local/lib/tidepool/agent/linux/<arch>/tidepool`, `/usr/local/bin/tidepool` being a link to its own (§7.6.4). `tofu` and the `docker` CLI are downloaded pinned by version and SHA-256 checksum; `mosh-server`, `jq` and the `ssh` client are Debian packages, installed without a pinned version from the release of the base image, which is pinned by digest.

The container starts as root only to prepare: when `/data` doesn't belong to the unprivileged user `tidepool` (uid and gid 65532), as with a fresh bind mount, it is given to that user, and the server then runs as `tidepool`. While the container keeps the `NET_BIND_SERVICE` capability, as it does by default, the server gets that one capability, so the gateway can listen on port 22 without root. To run with every capability dropped, start the container as the user too (`--cap-drop ALL --user 65532:65532`), with `/data` already owned by uid 65532 and the gateway on a port of 1024 or above (`TIDEPOOL_SERVER_SSH_LISTEN=:2222`); without `--user`, such a container stops with a message saying so. CLI commands run inside the container take `--user tidepool` (`docker exec --user tidepool tidepool tidepool ...`), since `docker exec` otherwise runs as root. Using the control server's own Docker socket (§7.3.5) also needs the socket's group added to the container (`--group-add "$(stat -c %g /var/run/docker.sock)"`), which the server keeps. Images are published for every release as `ghcr.io/josegonzalez/tidepool:<version>`, with `<major>.<minor>` and `latest` moved by releases that are not prereleases, and are signed with cosign's keyless mode. The base server image for the Docker example provider, `ghcr.io/josegonzalez/tidepool-base` (§7.3.5), is published and signed the same way, with the same tags.

### 15.3 SSH port and the host's sshd

The gateway listens on port 22 by default (`TIDEPOOL_SERVER_SSH_LISTEN`), so users can type `ssh brave-otter@tidepool.example.com`. The host's own sshd must then move to another port (for example 2222) before Tidepool starts; the documentation walks through this, and through the alternative of leaving the host's sshd on 22 and setting the gateway to another port, which `tidepool ssh-config` hides from users.

### 15.4 Network and firewall

Open the gateway's SSH port (TCP), the mosh range (UDP 60000-61000 by default), HTTPS, and the agent listener's port (`server.agent_listen`, TCP 8443 by default) to the servers and hosts whose agents join. In `private_network` reachability, the control server must also be on the providers' private networks.

### 15.5 TLS

TLS for the UI, the API and previews is the operator's: either give Tidepool a certificate for the public URL and a wildcard certificate for the preview domain, or put a reverse proxy in front that ends TLS and forwards to Tidepool's HTTP port, with a wildcard DNS record for the preview domain pointing at it. Tidepool does not request certificates itself. The agent listener is different: Tidepool always ends its TLS, with a certificate from its own TLS CA, because agents authenticate with client certificates (§7.4.4). A proxy in front of that port must pass the TCP connection through untouched (TLS passthrough), never end TLS.

### 15.6 Upgrading

Pull the new image and restart the container. On `docker stop` (SIGTERM) the server stops accepting connections and gives requests in flight and running jobs up to 8 seconds, so it exits before Docker's default 10-second stop timeout; streams and WebSockets are closed at that deadline. Database migrations run at startup. Gateway, mosh and web terminal sessions drop during the restart; direct sessions continue. Agents see the new version and upgrade themselves (§7.6.4).

### 15.7 Backup and restore

Back up:

1. the database, which replication and snapshots (§7.33.2) already send to the archive backend;
2. the `/data/keys` directory, which holds the OpenTofu state key, the provider env key (`provider-env.key`), the SSH CA, the TLS CA, the OIDC signing key and the gateway host key, with the generations a rotation made (§8.7.4), and is not in the database (§7.33.1). A backup taken before a rotation lacks its new keys, so take one after each rotation. Back it up apart from the database: a backup that holds both gives away the providers' variables. With `keys.kms` set (§8.7.3) the directory holds only wrapped keys, so it can be backed up with the database, and restoring needs access to the same KMS key; take care that the KMS key is not deleted, since the wrapped keys can't be opened without it, or run `tidepool keys unwrap` to go back to key files. Without `provider-env.key`, a database whose providers have variables, or whose users have home credentials, won't start; if the key is lost, make a new one (`openssl rand -base64 32`, saved as `provider-env.key` with mode 0600) and enter each provider's variables and each home credential again. Without `tofu-state.key` (or `TIDEPOOL_TOFU_STATE_KEY`), a database with encrypted OpenTofu states won't start, and the states can't be read without it, so what those servers' modules made has to be removed at the cloud by hand;
3. recordings not yet archived, if losing them would matter (§7.16).

To restore, put the keys back under `/data/keys` (with `keys.kms`, give the new server the same configuration and access to the KMS key), restore the database from the latest replica or snapshot, and start Tidepool. Reconciliation (§7.1.4) then reports any difference between the restored database and the providers.

### 15.8 Local quick start

Two ways to run all of Tidepool on one machine, for trying it out and for developing Tidepool itself.

**macOS with OrbStack.**

1. Install OrbStack and run the Tidepool container in OrbStack's Docker, with the gateway on port 2222.
2. Configure the shipped OrbStack provider script in local mode (it calls `orb` on the same Mac) and the shipped `orbstack-dev` template: isolated machines, `sync` home mode against a local MinIO container, tunnel reachability.
3. Sign in as the bootstrap admin with the temporary password from the container's log (§15.2), add an SSH key, and run `tidepool create --connect`.

**Linux with Incus.**

1. Install Incus and initialize a storage pool.
2. Run the Tidepool container with host networking and access to the Incus socket.
3. Configure the shipped Incus provider (script or module) and the `incus-dev` template: `block` home mode on Incus custom storage volumes, tunnel reachability.
4. Sign in, add an SSH key, and run `tidepool create --connect`.

## 16. Resolved trade-offs index

- **Scripts and OpenTofu modules instead of native cloud drivers** (§7.3).
- **Best-effort recording of direct sessions**, flagged when the agent goes missing (§7.6.5).
- **Block-mode homes live in one provider and region** and cannot be shared live by a second server (§7.9.3).
- **xterm.js loaded only on terminal pages**, outside the main asset budget (§7.14).
- **Input capture is a per-template choice** despite capturing typed secrets (§7.15.1).
- **Unarchived recordings exist only on the control server's disk** (§7.16).
- **Opt-in stored credentials for secret stores without federation** (§7.19.4).
- **OpenTofu state key kept outside the database**, so backups need the key file too (§7.33.1).
- **The control server's Docker socket allowed** for the Docker provider, despite being root on the host (§7.3.5).
- **Silent, audited admin watching** of live sessions (§7.17.2).
- **Agentless hosts allowed**, audited only through the gateway (§7.35.1).
- **Break-glass allowed per profile**, alerted and reviewed rather than prevented (§7.35.7).
- **Host keys accepted on first use, and agent-reported key changes accepted automatically**, rather than verified by an admin each time (§7.11.7).
- **Credentials injected by the gateway** for agentless hosts that can't trust the CA, bending the no-secrets principle for one login at a time (§7.19.5).
- **Labels from cloud tags** register and place discovered hosts automatically (§7.35.13).
- **Key rotation steps that don't wait** for stopped or offline servers (§8.7.4).

## 17. Open questions

None at the time of writing. Every question raised while drafting this document has been settled; new questions raised in review go here.

## 18. Future enhancements (post-v1)

- OIDC sign-in for the web UI (proxy-header sign-in covers SSO through an auth proxy today, §7.26.1).
- Short-lived SSH certificates for users, in place of uploaded keys.
- An active/standby or multi-node control plane (§8.4).
- Go-native cloud drivers alongside scripts and modules (§7.3).
- First-class IDE integration (§7.11.5).

## 19. Success criteria

The v1 release is considered successful if:

1. The gateway and recording add under 5ms p99 per keystroke over a direct connection on the same network (§8.1).
2. One control server handles about 25 users, about 50 servers and about 50 concurrent sessions, with recording and live views on (§8.2).
3. The full cycle of create, idle, stop or terminate, and recreate with the same home and data volume works on every shipped provider example: DigitalOcean, AWS EC2, Incus/LXD, OrbStack and Docker (local, remote and OrbStack Docker hosts), as scripts and as modules where shipped (§7.3.3, §7.3.5).
4. Gateway, mosh and web terminal sessions are recorded, play back in the session player, and are found by metadata, output and command search (§7.15, §7.30).
5. The local quick start works end to end on a Mac with OrbStack and on Linux with Incus (§15.8).
6. The web UI meets WCAG 2.2 AA (§8.8), and every view, including the web terminal, works on a phone.
7. Provisioning times are measured and shown per step and template (§8.1).
8. An agent-enrolled host and an agentless host can be enrolled, reached with standing access and with an approved just-in-time grant, and every session to them appears in recordings and the audit log; on a `gateway_only` host, a login that does not go through the gateway is refused (§7.35).
