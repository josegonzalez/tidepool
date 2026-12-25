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

`sudo -l` doesn't say whom a rule is for, so the agent reads the host's sudoers only for whether they name the account, and only when it is in one of useradd's default groups. What it can't look into, such as a netgroup, an escaped name, an include for each host or rules from a directory, counts as naming it. sudo-rs lists no defaults, so there the files are read for any account that everyone's rules allow something. It ignores `!authenticate` but follows `!targetpw` and `!rootpw`, and classic sudo, which Ubuntu 26.04 installs beside it, follows all of them. An older sudo-rs, as Debian 13's 0.2.5, says that root may not execute `list` as an account that has no rule, also when root may; the agent takes that very answer as no rule. Any other answer it doesn't know refuses the account, and the reason names the program.

The minute's sweep works on each host in the background and skips one an earlier sweep still works on. A host gets a minute in each sweep, and the next goes on where that ended, so neither a host nor an account that hangs keeps others from being ended. An agent from before it could make accounts has its row deleted when it refuses, unless the account is known to be there.

Password ageing stopped the accounts of servers' owners and guests as well, so it is off for every account without a password.

`Permissions.HostLogin` is gone: only its tests used it, and it said that mapped logins could have sudo.

§7.11.2, §7.11.3, §7.11.4, §7.35.1, §7.35.3 and §7.35.5 are updated.

`gateway_only` is enforced only when the gateway can get in, and the agent checks that itself as root, last with a handshake with the running sshd and a second read of its plan. The plan says `gateway_only`, `direct_allowed` or `keep`; `keep` is what a host gets whose key, trust or profile isn't in order, so losing one never reopens a host. The enforcement has its own message and columns (migration 0051) beside the trust's. `direct_allowed` leaves a host alone: the certificates for direct logins and their recording are #303's, which also has to decide at which address users reach a host with an agent.

Whether it is in force is told of the running sshd. The agent goes by the `sshd-told` note of #311: an sshd with new sockets has read the settings as they were at the note's stamp, whoever reloaded it. The stamp now covers every included file and folder by change time, since an admin can add a drop-in, reload, and take it away again without a reload: the files are then as before, but sshd still has the drop-in's settings. A key and a certificate log in by the same method, so what sshd offers can't show that authorized keys are off; the note does. The connection the agent checks with asks for no login, since OpenSSH 9.8 turns an address away after failed ones, and the gateway comes from the same 127.0.0.1. After failed logins by others the agent is turned away too, tries for a few seconds and then reports that.

When sshd doesn't let the gateway in after the reload, the old settings come back, but a new host key or another setting that waited on the disk for a reload stays in effect. Another `Port` is refused before the reload.

In a `Match` block the agent has a list of harmless settings, not of dangerous ones: `sshd -T` doesn't show what a block changes, and an old name (`SkeyAuthentication`) or a second value (`AuthorizedKeysFile none .ssh/authorized_keys`) opened a host that was said to be closed. Whether sshd's own lists leave the gateway a login is worked out per login, since `AllowUsers` can name nobody that exists, or only accounts the profile's `login_mode` doesn't use. So the plan has `login_mode` and `own_logins`. This was compared with the logins real sshds accept on Debian, Ubuntu, AlmaLinux and Alpine.

An admin confirms each host before it is closed. The confirmation is a column of the host, and of a join token for one in advance. There is no such option on `POST /api/hosts`: it registers agentless hosts only. A host enrolled again has to be confirmed again, and until then the plan says `keep`, so a closed one isn't opened.

A closed host can't be deregistered without `force`, until #76 cleans up. "Connected" is that the agent was seen within 90 seconds, read in the same transaction.

A profile without `standing_access` lets nobody in through the gateway before grants (#74), so the plan says `keep` for it.

§7.35.4, §7.35.11 and §13.13 are updated.

## Why

The user decided that `gateway_only` waits for the CA's trust and a pinned key, since it is the default and would otherwise have locked every enrolled host. The user decided that a rule must name `"@self"` for an account, that `sudo` is that account's alone, that admins may use any login, and that a plain address offers only the logins their rules name. The lead asked that a failed read refuses and that open connections end without waiting for the sweep. The lead put hosts before shared servers, since another user picks a shared server's name and the caller doesn't accept a share, and kept a plain name a forward on a server's connection, since an admin sees every host. The user decided that an admin confirms a host before it is closed for the first time, and again after it was enrolled again, since key-based automation stops working. The lead decided that a closed host isn't deregistered without force, and that only an admin forces it while its agent is connected. Ending a connection when more is recorded keeps a session from running on less recording than the profile asks for.
