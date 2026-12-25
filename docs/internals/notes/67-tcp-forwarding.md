# #67 TCP forwarding

## What the PRD said

§7.18.3 said raw TCP ports are forwarded through the CLI only: `tidepool forward brave-otter 5432` listens locally and tunnels to the port through the gateway. §7.23 listed `forward` among the CLI's commands and said `tidepool ssh` and `tidepool mosh` wrap the system clients. §7.11.4 already gave the gateway's port forwarding its permission, limits and metadata (#47), and §7.7.1 its activity.

It didn't say how the command reaches the gateway, how the server is named there, where it listens, what it does for a server that is stopped or isn't the caller's, or how a refusal is shown when there is no session to show it on.

## What was done

`tidepool forward <server> <port>` runs the system `ssh -N -o ExitOnForwardFailure=yes -L <bind>:<local>:127.0.0.1:<port> -p <gateway port> -- <server id>@<gateway host>`, with the gateway's address from `GET /api/gateway`, and exits with ssh's status. `--local-port` defaults to the server's port and `--bind` to `127.0.0.1`; `--bind` takes an IP address only, and one that isn't a loopback address is warned of on stderr. The target is always the server's loopback, one port per command. The server's id must be shaped as ids are (26 of `a-z` and `2-7`) before it is given to ssh.

An interrupt (Ctrl-C or SIGTERM) sends ssh SIGTERM and waits for it, killing it after 5 seconds, and the command exits with 130, as every interrupted command of the CLI does. When ssh ends first with a signal or its own error status, the command waits 100 milliseconds for the interrupt before taking ssh's status for its own. The CLI framework's `Gracefully stopping...` line is still printed on the interrupt; it can't be turned off from a command.

Before it runs ssh it reads the caller (`GET /api/me`), the server and, for anyone without the stored admin role, their permissions (`GET /api/me/access`), and refuses a server that isn't the caller's own, one that isn't running (naming `tidepool start`), and a caller without `port_forwarding`. A name is looked up among the caller's own servers only, and ownership is compared by user id. The gateway still enforces all three.

Nothing changed on the control server. No table, migration, API endpoint or scope was added, the `previews.protocol` column stays `http`, and the previews' tunnel dialer stays theirs. The OpenSSH integration test now sends bytes through a real `ssh -N -L` with these arguments and checks the `forward` session.

PRD sections updated: §7.18.3.

## Why

The PRD names the gateway, and the gateway's forwarding already has the permission, the caps, the session metadata and the activity signal, so a wrapper is all that was missing. A path of its own through the control server's HTTP listener would have let an API token reach raw ports without the user's SSH key and outside those rules. Wrapping the system ssh, as `sessions join` does and §7.23 says of `tidepool ssh`, uses the user's own client, config, agent and keys.

The server is named by its id because an id names one server whatever it or its owner is called, and a connection named for the caller's username waits 10 seconds for a ProxyJump before it hops (§7.11.2). The id's shape is checked because the user of ssh's destination is `%r` in the user's ssh_config, which can reach commands there. The target is `127.0.0.1` rather than `localhost` because the gateway takes port 22 of a host that names one of the caller's servers for a ProxyJump, and a server can be named `localhost`.

The pre-checks follow the gateway's rules so the command never refuses what the gateway would allow, or the reverse: an admin who shares a server's name with another user's isn't told the name is ambiguous, and an admin through the auth proxy's group, whom the gateway doesn't know as one, needs the permission. Review found that a SIGTERM left ssh running with the port held while the command waited out the framework's grace period; ssh is now tied to the command's context. 130 was chosen over 0 for an interrupted forward because it is what the framework returns for every interrupted command. With `-N` no session opens, and the gateway shows a refused route only on a session, so ssh would sit listening and fail each connection; the command says why first instead. A stopped server is refused rather than started, as previews never start one, and `connect.on_stopped` can't ask without a session.

One forward is one hop, which is one stream of the tunnel's 64, and its connections are channels inside it (at most 64 per connection, §7.11.4), so it leaves the previews' 32 alone.

The lead approved the design before it was built: a wrapper with no server changes, no `--start`, one port on the loopback, and `tidepool ssh` left for later.
