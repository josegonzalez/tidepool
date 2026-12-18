# #145 Tunnel open limits

## What the PRD said

§7.6.2 limited the control stream to 16 messages at once and one more each second, per tunnel, and had a newer tunnel replace the agent's earlier one, auditing `agent_tunnel.replace` and `agent_tunnel.address_change` once per pair of certificate and address. Nothing limited how often an agent opens tunnels, so an agent reconnecting in a loop got a fresh message budget each time, and each tunnel wrote `agent_last_seen_at` and, from changing addresses, audit rows.

## What was done

An agent opens at most 5 tunnels at once and one more each 10 seconds. A tunnel past that is refused with `429 tunnel_rate_limited` and a `Retry-After` of the seconds until the next one, rounded up, before the WebSocket opens, so no hello is read and nothing is written; the control server logs the refusal and the agent logs the answer's code and message and waits the longer of the `Retry-After` and its own backoff. A `429` doesn't roll back an upgrade on trial (§7.6.4). The control message budget (16 at once, then one each second) is now kept per agent in the hub across its tunnels, so reconnecting doesn't refill it. The audits an agent's tunnels write (`agent_tunnel.replace`, `agent_tunnel.address_change` and `agent.upgrade_failed`) are at most 10 at once and one more each 6 minutes per agent; one past that is logged and not counted as audited, so a later tunnel records it, and the next one recorded carries the count of those left out as `suppressed`. Each limit holds at most 10,000 agents, drops an agent once its budget has refilled (a day after its last refusal while it has refusals to count), and when full drops the agent closest to refilled.

PRD sections updated: §7.6.2 (the message budget per agent, a new open limits rule, and the `Retry-After` of a refused tunnel in the backoff).

## Why

The security review of #143 found that a tenant could turn a reconnect loop into steady database writes. The lead approved these numbers and the wait (2026-12-18): 5 at once rather than 3, since the agent's backoff (waits of at least 0.5, 1, 2, 4 and 8 seconds, then up to 30) stays within 5 and one each 10 seconds even when every tunnel closes as soon as it opens, while 3 or 4 would refuse a healthy agent on a flapping network; the refused agent waits only until the next open, rather than a fixed penalty. The limits are kept by the agent the certificate names rather than by its serial, since a renewal gives the agent a new certificate and reconnects at once: by serial, an agent could renew to start its limits over, and the message budget, kept by the same key, would refill too. Dropping a refilled budget loses nothing, as it is the same as a new one, which is what bounds the memory without a timer.
