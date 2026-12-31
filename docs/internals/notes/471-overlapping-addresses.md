# #471 refuse sshd addresses that overlap the gateway's

## What the PRD said

§7.35.4 had sshd's settings listen on `127.0.0.1:22` or `0.0.0.0:22` without an `rdomain`, whatever other addresses they had. sshd gets only one of two addresses that overlap. With `0.0.0.0:22` and then another of the machine's own IPv4 addresses on port 22 it gets the second, and no longer answers the gateway.

## What was done

One of the gateway's two addresses must have no other that overlaps it and that sshd tries to bind earlier. The two don't count against each other. Any other counts whether or not sshd gets it. PRD §7.35.4 gives the order, and which addresses overlap. The error names the two addresses, and says to put `ListenAddress 127.0.0.1:22` before every other one.

Two kinds of settings are refused although the gateway may get in: `0.0.0.0:22` with an address after it that the machine doesn't have, and an address in a VRF before the gateway's, which #467 accepted. A closed host with nothing unfinished stays closed then, with the error. In two states the agent now opens a host with such settings, where it kept it closed before:

- The closing isn't finished, and the agent recognizes that sshd has read the settings. The host opens, and the error is reported. While sshd hasn't read them, it isn't reloaded and the host stays closed, where the agent had it reload before.
- An admin switched the host to `direct_allowed`, which failed before the agent's lines were out of sshd's settings, and then back to `gateway_only`. The host opens, and the first plan reports no error. The next one does.

The logins that the host's own settings allow, passwords included, then work again until the host is closed, for which the settings have to pass the check.

A limit stays. The check comes before sshd reads changed settings. When sshd has read settings with such an overlap already, the agent reports it, but any start of sshd can still bind the other address first and keep the gateway out, as when the machine has got the address since. That includes the reload with which the agent gets back an address that sshd lost, since settings that sshd has read are read again without the check (#460).

## Why

The order is the same in OpenSSH 7.7, 8.9, 10.0 and 10.2, at a start and at a reload. It was tried with 8.9 and 10.0. The machine may get an address later, so the agent doesn't look whether it has it now. `sshd -T` doesn't tell a VRF from another device, and with the sysctl `net.ipv4.tcp_l3mdev_accept` a VRF overlaps as well.
