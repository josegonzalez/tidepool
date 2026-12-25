# Tidepool

A self-hosted manager for ephemeral development servers. Developers spin up a server when they need one, connect over SSH, mosh or a browser terminal, and Tidepool stops or terminates it after a period of inactivity or when it reaches its maximum lifetime.

> **Status:** design phase. The [product requirements document](docs/internals/PRD.md) describes v1; there is no code yet, so the commands below show the intended experience.

- Create servers on demand from the web UI, the CLI, the API, or by connecting to a server that does not exist yet. Warm pools make starts fast.
- Idle and lifetime timers with warnings before a server is stopped or terminated, and a per-server pause when one needs to stay up.
- Each user's home follows them from server to server, and each named server keeps its data volume across terminate and recreate. New homes are seeded from files edited in the UI, an uploaded archive, a seed snapshot, and the user's dotfiles.
- An SSH gateway that records sessions for playback, live viewing and search, Teleport-style. Mosh and the web terminal go through the same recording path.
- Shared servers, approved joins into live sessions, and HTTP and TCP port previews.
- Secrets pulled onto servers from Vault, AWS, GCP or Azure with OIDC identity tokens, so Tidepool never holds secret values.
- Pluggable providers as scripts or OpenTofu/Terraform modules, with examples for DigitalOcean, AWS EC2, Incus/LXD, OrbStack and Docker.
- Admin-defined, versioned templates that set every policy: idle action, recording, previews, storage, networking and quotas.
- Audited SSH access to long-lived servers too: enroll a host with the agent (or without it), grant logins by label or just in time with approvals, and record every session the same way.
- Ships as a single Go binary in one Docker container, with all control state in one SQLite database.

## Quick start

Run the control server:

```bash
docker run -d --name tidepool \
  --network host \
  -v /var/lib/tidepool:/data \
  -e TIDEPOOL_SERVER_PUBLIC_URL=https://tidepool.example.com \
  -e TIDEPOOL_USERS_PREVIEW_DOMAIN=preview.example.com \
  -e TIDEPOOL_AUTH_BOOTSTRAP_ADMIN=admin \
  ghcr.io/josegonzalez/tidepool:latest
```

Sign in as `admin` with the temporary password the first start writes to the log (`docker logs tidepool`), choose your own, configure a provider and a template, then sign the CLI in, add an SSH key, create a server and connect:

```bash
tidepool login --server https://tidepool.example.com
tidepool ssh-keys add ~/.ssh/id_ed25519.pub
tidepool create --connect
```

Or connect over plain SSH or mosh, which creates or starts the server as the admin has configured:

```bash
ssh brave-otter@tidepool.example.com
mosh brave-otter@tidepool.example.com
```

To try everything on one machine, see the local quick start for OrbStack on a Mac and Incus on Linux in [§15.8 of the PRD](docs/internals/PRD.md#158-local-quick-start).

## Documentation

The documentation is in [`docs/`](docs/README.md). Start with the [product requirements document](docs/internals/PRD.md).

## License

MIT. See [LICENSE](LICENSE).
