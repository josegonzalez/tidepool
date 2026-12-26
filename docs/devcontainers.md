# Devcontainers

On a server made from a repository with a `devcontainer.json`, on a template with devcontainers, your sessions start inside the devcontainer, as its remote user, in its workspace folder. That covers `ssh` through the gateway, the web terminal, mosh, `scp`, `sftp` and direct ssh. When the container isn't running, the session starts on the server itself and says so.

## Reaching the server itself

Admins, and users whose permission sets have `host_shell`, reach the server itself with `tidepool connect --host-shell <server>`, `ssh <server>~host@<gateway>`, or "Open host shell" on the server's page.

## Ports

`tidepool forward`, and `ssh -L` to `localhost`, `127.0.0.1` or `::1`, reach the port in the devcontainer while it runs, and the server itself when it doesn't. A preview tries the devcontainer first and then the server itself. Forwards to other addresses, remote forwards (`-R`) and connections to `<server>~host` use the server itself.

- When nothing in the devcontainer listens on the port, the forward is refused. For a service on the server itself, forward through `<server>~host`, as in `ssh -N -L 5432:localhost:5432 <server>~host@<gateway>`.
- At most 16 forwarded connections into a server's devcontainer can be open at once, and none can be opened while 40 connections to the server, forwards and previews are open. On a server without a running devcontainer, forwards go on through the server itself for up to a minute then, and are refused after that. A devcontainer started in that minute may not be noticed: the forward still reaches the server's own port.

## Your SSH agent

When you connect with a forwarded agent (`ssh -A`), `SSH_AUTH_SOCK` works in the devcontainer too, for as long as the session lasts, so `git push` over SSH uses your keys. You need the `agent_forwarding` permission.

- Any program that runs as the devcontainer's remote user can use your agent while such a session is open, your other sessions there and the repository's own code included. Sessions of the same user can't be kept apart, as on a server without a devcontainer. To keep your agent from the repository's code, connect without `-A`, or use it on [the server itself](#reaching-the-server-itself), as in `ssh -A <server>~host@<gateway>`.
- A `tmux` server you leave running loses the agent with the session that started it. New windows get the agent of the session you attach from, old ones don't.
- An `SSH_AUTH_SOCK` in the devcontainer's `remoteEnv` is used instead of yours.
- `sftp`, mosh and the web terminal don't forward your agent.

## Rebuilding the container

After you change `devcontainer.json`, run `devcontainer up --remove-existing-container --workspace-folder .` in the repository on the server itself. Within 30 seconds new sessions enter the new container, with the remote user, workspace folder and `remoteEnv` it has now. The same goes for a container you start by hand after its first build failed.

- New sessions may enter a container you rebuild before its `postCreateCommand` has ended, so wait for `devcontainer up` to finish. When Tidepool builds the container as the server starts, it waits for it.
- A plain `devcontainer up` keeps a container that is there. A change of the remote user, the workspace folder or `remoteEnv` then reaches your sessions once the container is rebuilt or the server restarts.
- When sessions can't run in the new container, they start on the server itself and say why. Tidepool looks at that container again after 5 minutes, and at another one within 30 seconds.

## What keeps running after a session

When your connection drops, or Tidepool ends the session, what the session left running in the container is ended. These carry on, as they would on a server without a container:

- a program that went to a session of its own, such as a `tmux` server or a daemon
- a program run as another user, as with `sudo`, without a terminal
- whatever was running in a container that was paused at that moment

Everything else ends with a dropped connection, a `nohup` job too, unlike on the server itself. Start what should go on with `setsid`, or in `tmux`.

What carries on also does when access is revoked: taking away a user's key or access, or disabling them, ends their sessions, but not the programs that carry on after one. To end those, stop the container (`docker stop <container>` on the server itself) or stop the server, which its owner or an admin can do.
