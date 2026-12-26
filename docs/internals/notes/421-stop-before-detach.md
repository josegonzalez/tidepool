# #421 Stop the instance before its volumes are detached

## What the PRD said

A terminate has the agent unmount before the volumes are detached (§7.4.5). The agent only ever unmounted a network home, so a block volume was detached from a running machine while it was mounted, and what the server wrote last could be lost.

## What was done

A terminate, or the cleanup of a failed server, has the provider stop the instance and detaches the volumes once `status` says that it is stopped. An instance that is stopped already isn't stopped again. While the stop fails, or `status` doesn't say stopped, nothing is detached or destroyed: the attempt fails, the progress log says why, and after five failures in a row an admin sees the job as stuck (§7.34.2).

A provider without `stop` goes on detaching from a running machine, and the progress log and §7.4.5 say that the last writes may be lost.

The instance isn't stopped when the server has no volumes at the provider, or when the provider answered `volume-detach` as unsupported in the last 24 hours. That answer is kept in `provider_volume_modes`, so it outlives a restart. The first terminate on such a provider still stops the instance once.

§7.3 now says that `stop` shuts the system down cleanly, cuts the power when that takes too long, and returns once the instance is off. Without the cut, an owner who is root could make the shutdown hang, terminate the server and keep a machine running that no quota counts. Both Docker examples kill a container after 10 seconds.

An owner's own detach of a data volume from a stopped server asks `status` once, and answers 409 until it says stopped.

When a provider that was thought not to detach volumes does so after all, the instance wasn't stopped first, and the progress log says that the last writes may be lost.

This replaces the stop after a failed detach of #361. An instance that `status` says is gone now always takes a second attempt, 30 seconds later, when it had volumes.

## Why

The instance's own shutdown unmounts everything and writes it out, also when the agent is offline or a process holds the volume. An unmount by the agent would need all of that built again, and would fail for a volume in use.

`status` is asked instead of trusting the server's recorded state, since a `stop` may have returned before the machine was off.
