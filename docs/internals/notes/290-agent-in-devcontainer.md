# #290 The SSH agent in the devcontainer

## What the PRD said

§7.20.3 said that a forwarded SSH agent reaches the server and not the devcontainer, and that an interactive session is told so. The issue asks for it to work in the container for the owner's sessions, for as long as the session lasts and for that session alone.

## What was done

A session with a forwarded agent gets a socket in the container. Tidepool's agent has a helper make it as the container's remote user, and the session's login shell or recorder holds its listener and relays to the session's own agent. §7.20.3 says how, who reaches it and what ends it.

"For that session alone" isn't kept between sessions of the same user: they run as one uid, and nothing on Linux keeps the programs of one uid from each other's sockets. The PRD and the user docs say so.

`ssh -A` is all it takes, on every server.

## Why

The user decided that `ssh -A` is enough, as on any other server, though the repository's code runs as the remote user and can use the agent while such a session is open. The docs explain that, and how to reach the server itself instead.

The lead chose this over the two other ways, that `remoteEnv` wins, and that no path stays the same for old `tmux` panes, since every session would then share the agent.

- `sh` can't listen on a socket, so a relay started with `docker exec` needs a binary of ours in every container, which fails on one that is read-only or `noexec`.
- A mounted folder is fixed when a container is made, so one that is there, or that the owner rebuilds by hand, wouldn't have it.
- An agent that kept the listener would end every session's agent when it restarts.

The agent removes the socket, once the session's connection to it is closed, rather than the session with a `docker exec` at its end. Every command with `ssh -A` waited for that one, up to 10 seconds when Docker hangs, and a session that was killed left its folder.

The connection a session keeps open for this was first counted among the 256 direct sessions, so one with `ssh -A` took two places and one through the gateway took one. It now has a limit of its own, also 256 (#430). A helper that is given up on may have made its folder before it was killed, so the removal is tried once it has ended.

The helper is a process of its own since the container decides what its paths lead to, and may hold up whoever opens them. It is closed to tracing before it enters, because a container that shares the server's process ids and runs as its root has the helper's uid, and could otherwise take over the threads that are still root's.

A `0700` folder with a random name isn't enough where `/tmp` or `/dev/shm` is shared: whoever has the same uid there lists the folder and connects. So the relay looks at which container the process that connects is in. It goes by control groups, which any account can read, where namespaces need root. With Linux before 6.5 a process that connected and ended could, if a process of the container got its id at once, still pass.

The remote user's ids are asked with `docker exec` rather than read from the container's `passwd` by root. A container that lies about them only gives its own socket to another of its users.

Tried with Docker 29.10 on Linux: `ssh-add -l` in a container listed the key as a user and as root, also in a read-only container with `ipc: host`, where a container that shares `/dev/shm` with the same uid was refused, as was another user of the container. The end-to-end suite can't cover this, since its server is an unprivileged container. Labelling the socket for SELinux wasn't tried, and stays a limit.
