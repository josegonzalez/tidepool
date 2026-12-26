# #337 Push a terminating server's home after its agent restarted

## What the PRD said

A terminate has the agent push a sync home first (§7.9.5), and an agent of a terminating server gets no plan (§13.12). Nothing was said about an agent that started again in between, which has no sync settings.

## What was done

An agent that is asked for a final push and has no plan reads the sync settings and the owner's uid and gid from `GET /agent/sync`, and uses them for that push alone. Only the holder of the write lease whose restore finished gets them. §7.9.5 and §13.12 are updated.

An agent that still has its plan, but renewed its certificate since the terminate began, made its requests with the old certificate, which the renewal revoked. A final push now always uses the certificate its tunnel opened with.

The unmount of a network home needed no plan, but its script got an empty `TIDEPOOL_SERVER_ID` from such an agent. It now gets the id in the agent's certificate, as §7.9.6 says it does.

An older agent doesn't ask, and its push fails as before. It needs to only when it started again during the terminate; one that upgrades itself then asks once it runs the control server's version.

## Why

Every push failed, so the terminate was given up after 15 minutes, or the server was stopped keeping the lease.

The settings aren't in a shortened answer of `GET /agent/bootstrap`, since agents that never restarted read that too, and act on what it leaves out: a secrets refresh under way would remove the owner's secret files just before the push, and direct access would lose its keys, which ends its sessions.
