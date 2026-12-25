# #73 Host logins, accounts and sudo

## What the PRD said

§7.35.3 said permission sets grant mapped logins and that a host's certificate has exactly the login as its principal. It didn't say which logins an admin has, what happens to open connections when access changes, or how sessions on hosts are limited and seen. §7.35.1 said the gateway must check the address a name resolves to, for the addresses registration refuses. §7.11.3 gave every certificate a `source-address`. §7.11.2 didn't say what a ProxyJump to a host logs in as.

## What was done

`hosts.Service.Access` decides what a user may do on a host, and the gateway asks it when it routes a connection, right before the hop and at every change. The later sources of access, such as just-in-time grants (#74), are added there; until then a profile that turns standing access off allows no sessions.

An admin may use any login they name, but is offered only those their sets name. A connection to a host ends when its login goes, when the host's address changes and when the profile records more than one of its open sessions does. The host is cut off first; then its sessions are told why, for at most a second. The changes are told by the permission, role and group services, by every change to a host or profile and by a configuration reload; a check each minute is only a backstop, for the proxy's admin groups, which lapse without a change.

Registration and dialing share one list of refused addresses, which now includes `0.0.0.0/8`, the broadcast address, known metadata services and IPv4 addresses inside IPv6 ones. An agentless host's certificate has no `source-address`, as the gateway can't know the address the host sees behind NAT.

Agent-enrolled hosts are refused at the host key check until their agents report their keys (#121): the first key a host presents is kept as pending and never trusted. Admins see such a key, and one that changed, in the audit log only (`host_key.mismatch`), which the refusal points to, until #121 shows them. The host's sessions show no page or web terminal yet (#77).

A registered host comes before a server shared with the user wherever a name is resolved, and `tidepool ssh-config` and `tidepool connect` name shared servers by id. For the same reason a host's name can't be shaped like an id. On a connection already on a server, only `<login>+<host>` is a ProxyJump.

§7.11.2, §7.11.3, §7.11.4, §7.35.1 and §7.35.3 are updated.

## Why

The user decided that admins may use any login and that a plain address offers only the logins their rules name. The lead asked that a failed read refuses and that open connections end without waiting for the sweep. The lead put hosts before shared servers, since another user picks a shared server's name and the caller doesn't accept a share, and kept a plain name a forward on a server's connection, since an admin sees every host. Ending a connection when more is recorded keeps a session from running on less recording than the profile asks for.
