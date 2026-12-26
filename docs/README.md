# Documentation

- [Product requirements document](internals/PRD.md) - Tidepool's scope, requirements and design decisions.
- [Development](development.md) - setting up, tasks, test tiers, the coverage gate and the code layout, for people working on Tidepool.
- [Devcontainers](devcontainers.md) - where sessions start on a server with a devcontainer, reaching the server itself, which ports forwards and previews reach, using your SSH agent there, and what keeps running after a session.
- [Registered hosts](registered-hosts.md) - enrolling a host, connecting to it, its SSH host keys, asking for access for a limited time, breaking glass, your own account and sudo there, making the gateway the only way in, its sshd and other CAs, an sshd for the gateway alone, deregistering, and labels: where they come from and which of them to trust in access rules.
- [Docker provider](../examples/providers/docker/README.md) - installing and configuring the Docker example provider: hosts, sizes and the options templates choose.
- [OpenTofu Docker module](../examples/providers/opentofu-docker/README.md) - installing and configuring the OpenTofu Docker example module: its host, sizes, the options templates choose and what it doesn't support yet.
- [NFS network homes](../examples/storage/nfs/README.md) - mount and unmount scripts that give a template's servers shared homes on an NFS export.
- [JuiceFS network homes](../examples/storage/juicefs/README.md) - mount and unmount scripts that give a template's servers shared homes on a JuiceFS volume.

## Internals

These are design and development-process docs, not required reading for users.

- [Implementation plan](internals/IMPLEMENTATION-PLAN.md) - the milestones Tidepool is built in.
- [Implementation status](internals/IMPLEMENTATION-STATUS.md) - which plan items are done.
- [Implementation notes](internals/notes/README.md) - where the code deviates from the PRD, and why.
- [UI layout](internals/ui-layout.md) - the chosen designs and the rules pages follow.
