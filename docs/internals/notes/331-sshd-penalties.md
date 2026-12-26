# #331 sshd's penalties can lock the gateway out

## What the PRD said

Nothing of `PerSourcePenalties`. Since OpenSSH 9.8 sshd turns an address away for a while after failed logins. The gateway's connections to a server all come from its loopback, so failures there kept everyone out. The gateway only said that connecting to sshd failed.

## What was done

The `sshd` step adds `PerSourcePenaltyExemptList 127.0.0.1/32,::1/128` when sshd knows the option (§7.11.3). It asks with `sshd -T -f /dev/null`, which doesn't depend on the machine's own settings, since an sshd that doesn't know the option refuses to start with it.

A connection that sshd closes before SSH starts is refused with `sshd_turned_away` (§7.35.3), and the message says to try again in a minute. sshd's own line, `Not allowed at this time`, is the same for penalties and `MaxStartups` and is often lost, because sshd closes the connection while the gateway's first bytes are on their way. So the message names no single cause.

A connection that ended because the agent's tunnel did isn't said to be sshd turning the gateway away.

The docs name the setting for agentless hosts. On hosts with an agent, the agent sets it beside the SSH CA (§7.35.1), with the same checks and the same way back. A list of the host's own stays alone, and then the agent has none, in `sshd_config` or the drop-in. An sshd that doesn't know the option, installed later, has the agent take it out again.

What leaves the gateway out of the list is a warning with the line to add: in the `sshd` step's detail on a server, and in `sshd_warning` (§13.13) and `tidepool hosts show` on a host. It never fails the step or `ca_trust`. It stays until the sshd that runs has read the settings that end it, for which the agent has it reload when it can.

## Why

Measured with OpenSSH 10.0 and 10.6: four quick failed logins, or 16 connections that never log in, lock an address out. The gateway can cause the latter itself, with users who close a connection early. The lead chose to let a server's setting win over one in its image, whose entries it takes over, but to leave a host's own alone, and to show the warning where admins see the host's state.

The option is set only when every installed sshd knows it. The agent checks settings with the first sshd it finds, which may be older than the one that runs, and an sshd that doesn't know the option refuses to start.
