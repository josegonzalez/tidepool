# #299 Deleting an SSH key ends the user's gateway sessions

## What the PRD said

§7.12 said that when a plan takes a key or a forwarding away, the agent sends `SIGTERM` to every sshd connection process of the account's uid except those whose TCP peer is one of the agent's own loopback connections, which carry the gateway's sessions. It didn't say how the agent knows a process's TCP peer, what it does when it can't, or what happens to a login that is under way.

## What was done

The agent notes, for each connection it makes to sshd, the process of root's that serves it: the monitor. It finds the monitor right after connecting, by the inode of the socket sshd accepted for the connection's two whole addresses, and holds back what the gateway sends until it has, at most a second after sshd accepted the connection. A revocation spares every process that descends from a noted monitor through sshd's processes, and ends the account's other sshd processes. It also ends the monitor of a connection logging in as the account that has no process of the account's yet. Pids are compared with their start times, and signalled through a pidfd.

It then lists the processes again, with short waits, until every process it signalled is gone and one more listing finds nothing to end. The first listing holds up the plan and the rest runs in the background, for at most 5 seconds; a process still there by then is logged. An agent that stops, or restarts to upgrade itself, finishes that first, since the next one wouldn't know of the revocation. The later listings end only what belongs to the connections the first one found, and what a monitor that is gone left behind, so a login since with a key that is still allowed stays.

A process that can't be told from a direct connection's is ended, and logged. That is one whose monitor wasn't found in the 10 seconds after sshd accepted the connection, or whose monitor is gone.

The e2e suite runs a test of the agent's beside a real sshd in containers with and without `SYS_PTRACE`, and its `direct` step checks that a session through the gateway outlives the deleted key.

PRD sections updated: §7.12.

## Why

The agent used to read the links in `/proc/<pid>/fd` of the account's sshd processes at the revocation. Linux allows that only with `CAP_SYS_PTRACE` once a process has changed its uid, which sshd's processes have by then, the monitor included, since it takes the user's uid for a moment to read their files. Servers of the Docker example provider don't have it, so every session through the gateway ended with the direct ones. A child sshd forks for a command holds no socket just before it runs the command, so with the capability such commands still ended.

Before a user logs in, the monitor is a plain process of root's that the agent can read in a default container. sshd waits for the client's first bytes before it goes on, so holding those back makes the look certain rather than a race. This was checked with OpenSSH 9.2 (Debian 12), where every process is named `sshd`, and with 10.0 (Debian 13 and Fedora 43) and 10.6 (Alpine), which have `sshd-session`. Descent holds for every process of a connection, whatever it holds open.

Testing showed that a login under way when its key was deleted could outlive it: sshd had let it in, and no process ran as the account yet when the agent looked. Ending such a connection's monitor closes most of that. A monitor that gets the signal while it forks the user's process still finishes the fork, and the child, which doesn't get the signal, could show only after the last listing. Once the monitor is gone the child has to show, so the agent waits for that before it lists the last time.

Such an orphan has pid 1 as its parent, sshd's name, and the account's uid or, for a moment, root's with the account in its title. With a listener running, every live connection's processes have an sshd above them, so one without is what a connection that ended left, and ending it takes nothing from a connection in use. It can't be told whether the connection was the gateway's, so it counts in the warning. Where a connection's monitor is itself right under pid 1, as with a systemd socket that starts an sshd per connection or a container whose pid 1 is sshd, a new direct login's monitor looks the same, and one that comes while a revocation waits is ended too; the user connects again.

sshd names the account in the monitor's title before it reads the account's keys (`mm_answer_pwnamallow` comes before `mm_answer_keyallowed` in its `monitor.c`), and the agent writes the keys before it lists the processes. So a connection that isn't named for the account at the first listing can't log in with the deleted key.

When the agent can't tell, ending the process keeps the promise that a deleted key's connections end; the cost is that a user reconnects through the gateway.
