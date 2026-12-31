# #467 refuse sshd addresses in another routing domain

## What the PRD said

§7.35.4 had sshd's settings listen on `127.0.0.1:22` or `0.0.0.0:22` before the agent closes a host or has a closed one's sshd reload. It didn't mention `rdomain`, which puts an address in another routing domain (VRF). The agent took `127.0.0.1:22 rdomain vrf1` for the gateway's way in, and sshd then no longer answered the gateway.

## What was done

An address counts only without an `rdomain` after it, and one without beside it was enough. Since #471 the order counts too: one with `rdomain` that comes first and overlaps it is refused. The error says that the agent can't tell whether the gateway reaches such an address. PRD §7.35.4 says so, and also that an unfinished closing opens the host when the agent recognizes that sshd has read settings that fail the check. Opening and deregistering a host are never held up by it.

`rdomain` also takes a device that isn't a VRF. With `rdomain lo` the gateway does get in, and the agent refuses it all the same. A closed host stays closed then, with the error. In two states the agent now opens a host with only such an address, where it kept it closed before:

- The closing isn't finished, and the agent recognizes that sshd has read the settings. The host opens, and the error is reported. After a reload by hand that the agent doesn't recognize it stays closed.
- An admin switched the host to `direct_allowed`, which failed before the agent's lines were out of sshd's settings, and then back to `gateway_only`. The host opens, though it may have been fully closed before, and the first plan reports no error. The next one does.

The logins that the host's own settings allow, passwords included, then work again until the host is closed, for which it needs an address without `rdomain`.

## Why

sshd on Linux takes any network device as a routing domain, and `sshd -T` doesn't say whether it is a VRF. It checks only the first 15 bytes of the name and prints all of it, so a name may hold a comma, spaces and another address. The agent therefore keeps the addresses apart by line. Taking `lo` would be a special case for a setting with no use here. The two states are accepted: they need an unfinished change together with such an address, and any other setting that this check refuses already opens the host there.
