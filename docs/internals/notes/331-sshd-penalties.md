# #331 sshd's penalties can lock the gateway out

## What the PRD said

Nothing of `PerSourcePenalties`. Since OpenSSH 9.8 sshd turns an address away for a while after failed logins. The gateway's connections to a server all come from its loopback, so failures there kept everyone out. The gateway only said that connecting to sshd failed.

## What was done

The `sshd` step adds `PerSourcePenaltyExemptList 127.0.0.1/32,::1/128` when sshd knows the option (§7.11.3). It asks with `sshd -T -f /dev/null`, which doesn't depend on the machine's own settings, since an sshd that doesn't know the option refuses to start with it.

A connection that sshd closes before SSH starts is refused with `sshd_turned_away` (§7.35.3), and the message says to try again in a minute. sshd's own line, `Not allowed at this time`, is the same for penalties and `MaxStartups` and is often lost, because sshd closes the connection while the gateway's first bytes are on their way. So the message names no single cause.

The docs name the setting for agentless hosts. The agent doesn't set it on registered hosts yet.

## Why

Measured with OpenSSH 10.0 and 10.6: four quick failed logins, or 16 connections that never log in, lock an address out. The gateway can cause the latter itself, with users who close a connection early. The lead chose to let a server's setting win over one in its image.
