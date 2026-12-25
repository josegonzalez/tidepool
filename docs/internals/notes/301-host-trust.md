# #301 A host can show as trusted before sshd reloads

## What the PRD said

§7.35.1 said the agent has sshd reload after it sets `TrustedUserCAKeys`, without saying how it finds sshd. It used systemd's units and the pid files `/run/sshd.pid` and `/var/run/sshd.pid`. An sshd with `PidFile none` or a pid file of its own counted as stopped, and the host was reported as trusting the SSH CA though sshd had not read the setting. `ca_trust_match_block` was `false` whenever `ca_trust` was `failed`, whether or not there was such a block.

## What was done

The agent finds sshd's listener through `/proc` and signals only a process that is certainly root's own, as §7.35.1 now lists. When it isn't certain it signals nothing, keeps the setting and reports `failed` with a text that says so, and tries again at each plan until it has reloaded an sshd. A note in the state directory (`sshd-unseen`) keeps that across restarts of the agent. No new state or migration was needed.

A host whose sshd is stopped now shows `failed` too, until sshd runs. A systemd unit counts as reloaded only when it is active, since `systemctl try-reload-or-restart` also succeeds for one that isn't. After a SIGHUP the agent waits until sshd listens on new sockets. It doesn't expect the same pid: with musl, as on Alpine, sshd becomes a daemon again and gets a new one.

`ca_trust_match_block` and `ca_trust_match_file` are left out unless `ca_trust` is `ok`.

The `sshd` step of ordinary servers shares the search, with one exception: an sshd whose title was cut, as with an almost empty environment, is reloaded when its usual pid file names it. On a registered host it isn't, since the agent can't rule out another settings file and would claim that the host trusts the SSH CA. When the agent isn't sure of a server's running sshd, the step says that it couldn't tell it and doesn't say that sshd trusts the SSH CA; the agent logs a warning and tries again every 5 minutes. A note in the state directory (`sshd-untold`) keeps that across restarts.

An sshd that shares its socket with another process, as one started by a socket unit, isn't signalled, and one that didn't listen again within 10 seconds isn't signalled again for the same setting (`sshd-told`): once it has new sockets it has read it. The new setting stays then, since sshd may have read it. The supervisor's check of the pid file now also needs root's uids and the installed `sshd`, or, for one from another folder, a listening socket. The agent never signals the latter.

## Why

The lead asked that nothing be signalled when in doubt, since a SIGHUP from root to the wrong process is worse than a host shown wrongly. A step that failed when the agent isn't sure of sshd would end a server that got ready before: a failed step is tried a few times and then fails the server, also at a restart, where sshd usually started with these settings already. The lead chose the exception for a cut title.

Leaving the field out is what the API can say truthfully: the agent sends no answer while something else is wrong, and absent already meant that nothing was reported.

An sshd that only runs per connection through inetd, or with another settings file, stays `failed`: the agent can't tell whether it reads the setting.
