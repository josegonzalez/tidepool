# #152 Cancel a gateway hop when the client leaves

## What the PRD said

§7.11.1 bounded opening the hop to 30 seconds and capped a user at 20 connections, without saying when a connection stops counting. The gateway noticed a client that left while its hop was being opened only once the hop finished or ran out of time, so the connection kept its slots against the user's and the gateway's limits until then, and a user who reconnected at once could be refused for connections already gone. §7.11.3 didn't say how such a connection is audited.

## What was done

Once a connection authenticates, the gateway watches for it to close. A connection that closes, because its handshake ran out of time, its client left, its user was disabled or the gateway is stopping, stops counting against the per-user and global connection limits as it closes, and cancels the connection's context, which gives up what it waits for: looking up the key's user during authentication and again after it, routing and the hop (the tunnel dial and the handshake with sshd). A key whose lookup was cut short this way isn't counted as a failure. A hop that opens just as the connection closes is closed. A connection that closes after authenticating and before its hop opens is audited once, as `gateway.refuse` with the new code `connection_closed`, unless routing, the hop or `Allow` returned a refusal of its own first, which is audited instead; nothing is shown, as the client is gone. When the user couldn't be read again, the entry names the user by id only. A failure of the hop's own that comes as the connection closes, such as a host key that doesn't match, is still logged as a warning. Sessions keep counting against the per-user session limit until their proxies end.

PRD sections updated: §7.11.1 (a closed connection gives up its hop and its slots at once) and §7.11.3 (the `connection_closed` audit).

## Why

The issue asked for the hop to be canceled and the slots given back at once. The lead asked that an abandoned hop be audited once, like a refused one; `connection_closed` says what happened without blaming the server, as `hop_failed` would, and still counts toward the 10 audited refusals a minute per user, so a tool that opens and drops connections in a loop can't fill the audit log.
