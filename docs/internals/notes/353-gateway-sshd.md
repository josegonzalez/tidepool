# #353 Users of a server can keep the gateway out of sshd

## What the PRD said

That someone on a server can hold open as many connections that don't log in as sshd takes at once (`MaxStartups`), which keeps the gateway out.

## What was done

On a server, each of the gateway's connections gets an sshd of its own (§7.11.3). With systemd, a socket unit in a network namespace that only root can enter starts it. Without, the agent starts it. sshd's listener stays the way when that fails.

On a registered host it takes `gateway_sshd: true` in the host's profile (§7.35.4). `sshd_warning` says when that has no effect.

## Why

The user chose to have it on every server, and on hosts as a setting that is off by default: it adds units to the operator's machine, and changes when sshd's settings apply.

Measured with OpenSSH 9.9 (AlmaLinux 9, SELinux enforcing) and 10.0 (Debian 13): with 200 to 300 connections held open, sshd's listener turned everyone away, and logins the new way went on. With and without systemd, a process that a session left ran on after the agent had ended, and a session that ran out of memory lost only the process that used it.

- With systemd the agent can't start sshd itself. Its children would end when the agent's unit restarts, and one that runs out of memory would have systemd restart the agent. Under SELinux sshd can't change to the user's domain from the agent's.
- Without systemd, neither ties a session to the agent: sshd gets a session of its own, so ending the agent's process group doesn't reach it, and the kernel ends only the process that uses the memory.
- An abstract or Unix socket can't take the place of the namespace, as sshd wants the address of its peer, which the certificates' `source-address` and `Match Address` go by.
- `sshd -i` reads the settings anew, and with broken ones it ends before it greets. So the agent waits for the greeting before it hands the connection on, and otherwise goes to the listener, which still has the settings it read before.
- The units are made at the first connection, in the background, since systemd reads all its units again for them. In an emulated virtual machine that took longer than the 5 seconds a connection waits, so the first login went to the full listener and failed. The next ones got in.
- The agent repeats the options of the sshd that listens, and looks at them again when that one is another process or has new sockets.
- systemd counts a connection of the socket until its sshd ended, and drops new ones past `MaxConnections`. With a limit of 256 a user could fill it for good, by stopping their own sshd process and disconnecting, again and again. So the limit is 65536, and the agent ends what a closed connection left. It ends the user's process first, so that root's still closes the session as usual.
- The agent finds which sshd serves a connection as before (§7.12), in the tables of the new namespace. One that it started itself it knows from the start.
