# #73 Host logins, accounts and sudo

## What the PRD said

§7.35.3 said permission sets grant mapped logins and that a host's certificate has exactly the login as its principal. It didn't say which logins an admin has, what happens to open connections when access changes, or how sessions on hosts are limited and seen. §7.35.1 said the gateway must check the address a name resolves to, for the addresses registration refuses. §7.11.3 gave every certificate a `source-address`. §7.11.2 didn't say what a ProxyJump to a host logs in as.

## What was done

`hosts.Service.Access` decides what a user may do on a host, and the gateway asks it when it routes a connection, right before the hop and at every change. The later sources of access, such as just-in-time grants (#74), are added there; until then a profile that turns standing access off allows no sessions.

An admin may use any login they name, but is offered only those their sets name. A connection to a host ends when its login goes, when the host's address changes and when the profile records more than one of its open sessions does. The host is cut off first; then its sessions are told why, for at most a second. The changes are told by the permission, role and group services, by every change to a host or profile and by a configuration reload; a check each minute is only a backstop, for the proxy's admin groups, which lapse without a change.

Registration and dialing share one list of refused addresses, which now includes `0.0.0.0/8`, the broadcast address, known metadata services and IPv4 addresses inside IPv6 ones. An agentless host's certificate has no `source-address`, as the gateway can't know the address the host sees behind NAT.

Agent-enrolled hosts are refused at the host key check until their agents report their keys (#121): the first key a host presents is kept as pending and never trusted. Admins see such a key, and one that changed, in the audit log only (`host_key.mismatch`), which the refusal points to, until #121 shows them. The host's sessions show no page or web terminal yet (#77).

A registered host comes before a server shared with the user wherever a name is resolved, and `tidepool ssh-config` and `tidepool connect` name shared servers by id. For the same reason a host's name can't be shaped like an id. On a connection already on a server, only `<login>+<host>` is a ProxyJump.

A rule grants a user's own account with `"@self"`. The accounts are made and ended by the code of shared servers' guests on both sides (`gateway.GuestAccounts`, the agent's guest streams), with a store of their own, `host_accounts`, and stricter checks in the agent: on a host it takes over nothing it didn't make. The account is made inside the host key check, so none is made on a host whose key isn't pinned.

A row in `host_accounts` stays after the account was ended, since the account does, and keeps its login from everyone else. Sudo is recorded before the agent gives it and forgotten after it took it away, so a lost answer leaves sudo to take away, never sudo nobody knows of.

A row says what was asked (`asked_at`) and what the agent confirmed (`made_at`). Only a made account reserves its login. A clear refusal deletes the row that attempt added; without a clear answer the row stays, and the next check asks the agent to end the account, whose answer tells whether there is one. Rows of accounts an enrolling agent reports for users nobody has have the user `made:<login>`.

The agent's file for an account says whether it was made, whether its rights were checked, and what ending it changed. `getent` can't tell a directory client that is offline from a name that doesn't exist, which the docs say. A lock an admin sets while the account is already ended can't be told from the agent's own. What the agent left when it ended an account is recognised by its expiry date, `!` and shell, so an admin who undoes a lock of their own afterwards is believed. A locked password alone, without the agent's expiry date or shell, is the admin's.

`sudo -l` doesn't say whom a rule is for, so the agent reads the host's sudoers only for whether they name the account, and only when it is in one of useradd's default groups. What it can't look into, such as a netgroup, an escaped name, an include for each host or rules from a directory, counts as naming it. sudo-rs lists no defaults, so there the files are read for any account that everyone's rules allow something. It ignores `!authenticate` but follows `!targetpw` and `!rootpw`, and classic sudo, which Ubuntu 26.04 installs beside it, follows all of them.

The minute's sweep works on each host in the background and skips one an earlier sweep still works on. A host gets a minute in each sweep, and the next goes on where that ended, so neither a host nor an account that hangs keeps others from being ended. An agent from before it could make accounts has its row deleted when it refuses, unless the account is known to be there.

Password ageing stopped the accounts of servers' owners and guests as well, so it is off for every account without a password.

`Permissions.HostLogin` is gone: only its tests used it, and it said that mapped logins could have sudo.

§7.11.2, §7.11.3, §7.11.4, §7.35.1, §7.35.3 and §7.35.5 are updated.

## Why

The user decided that a rule must name `"@self"` for an account, that `sudo` is that account's alone, that admins may use any login, and that a plain address offers only the logins their rules name. The lead asked that a failed read refuses and that open connections end without waiting for the sweep. The lead put hosts before shared servers, since another user picks a shared server's name and the caller doesn't accept a share, and kept a plain name a forward on a server's connection, since an admin sees every host. Ending a connection when more is recorded keeps a session from running on less recording than the profile asks for.
