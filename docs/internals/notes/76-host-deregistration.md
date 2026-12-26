# #76 Host deregistration

## What the PRD said

If its agent can be reached, deregistering a host removes Tidepool's CA trust and sshd changes, the sudoers drop-in and the accounts it created, and keeps their homes unless the admin chooses to remove them (§7.35.11). It didn't say what happens to a host that is away, how the agent learns of it, or what becomes of a home without its account.

## What was done

A host that is away is cleaned up too, when it is back. The host is deregistered at once in both cases, which revokes the agent's certificate, and the agent takes one path: it asks the control server whether its host is deregistered, undoes what it set up, says what it did, and stays idle.

The agent asks a new endpoint, `POST /agent/deregistered`, that needs no client certificate. An error code on the agent's other calls wouldn't do, since a certificate lasts 24 hours and an expired one ends in the TLS handshake. The agent sends its certificate and a signature over the host's id, the time and its report.

Kept homes belong to root and are closed to others. An option that only admins have removes them. A gateway-only host is still refused, and with `--force` its agent opens it. A machine that is also registered without an agent is refused until that is confirmed. A host that never comes back stays `pending`, without a limit and without an entry under "Needs attention". §7.35.11, §10.1 and §13.12 are updated.

## Why

Undoing things on a machine because of a mistake is worse than leaving them, so the agent acts only on a yes, and the server says yes only for a deregistration it recorded after it issued that certificate. A restored database that doesn't know the host, or still has it live, says no. Everyone else gets one answer, so a stranger can't learn which hosts exist.

A home that keeps the uid of an account that is gone would belong to whoever gets that uid next. Removing a home goes folder by folder with each one held open, so a link can't lead it out, and it stops at mounts, bind mounts of the same file system included, which it tells by the mount id of each folder it opened. When the kernel doesn't say the id, the home is kept.

A host's admin may have moved an account to a directory such as LDAP, with its login, uid and home. `getent` can't rule that out, as it finds nobody while the directory is down, just as when there is nobody. So the agent needs proof: it notes that it found the account in `/etc/passwd` before it removes it, and leaves the home and mail without that note. The note has the id of the deregistered host and is taken out again when the account can't be removed, so no later clean-up goes by it. The price is that the home of an account that the admin had deleted earlier stays, and is reported.

The report counts once. A host whose own ways in couldn't be opened is tried again every minute, as nobody could get in to mend it, or every hour when its own settings close it, but that isn't reported a second time.

Agents and hosts from before this aren't cleaned up. `docs/registered-hosts.md` has the steps to do that by hand.
