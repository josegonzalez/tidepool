# #76 Host health

## What the PRD said

A host whose agent stops reporting is shown as unreachable, and agentless hosts are checked by the gateway with a connection attempt on a schedule (§7.35.10). It didn't say when a host counts as unreachable, how often the checks run, what is recorded, or who sees the reason.

## What was done

A host is `unknown`, `ok`, `unreachable`, `key_changed` or `key_pending`. A host with an agent is unreachable 90 seconds after its agent was last seen, as a server is, and a control server that just started, or whose machine slept or had its clock set, gives every agent those 90 seconds again.

An agentless host is checked every `hosts.check_interval`, 5 minutes by default. The gateway connects, reads the SSH host key and leaves before a login. Each address of a name gets 4 seconds to answer and the whole check 15, so one that is silent doesn't use up the check. The gateway tries again a minute after a failure, and the second failure in a row makes the host unreachable. A login that works counts as a check, and one that can't connect asks for one. Only the address an admin set is checked, with the same refused addresses as a login.

`host.unreachable` and `host.reachable` are audited and shown in the admins' feed, once per change. Everyone who sees a host sees its health and since when. Only admins see why. Health never keeps anyone from connecting. The gateway tries all the same, and says since when the host has been unreachable if it can't connect.

An address and port gets at most four checks in ten minutes, which hosts registered there share by turns, and the interval can't be shorter than 3 minutes. §7.35.10, §7.25.1, §10.1 and §13.13 are updated.

## Why

A check without a login needs no account on the host and also finds a changed key, but sshd and fail2ban can count such connections against the gateway. Measured with OpenSSH 10.0 and its default `PerSourcePenalties`: about 17 connections within a few seconds without a login lock an address out, and 25 connections two seconds apart don't. A penalty of a second for each runs out long before the next check.

sshd logs a check as `Connection closed by <address> port <port> [preauth]`. fail2ban 1.1.0 doesn't count that line in its `normal` mode, the default, but does in `ddos` and `aggressive`. Its defaults ban an address after five such lines in ten minutes, which is why an address gets at most four checks in that time. Someone with stricter settings puts the gateway's address in `ignoreip`, or turns the checks off.
