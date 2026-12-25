# #342 Never push a half-restored home over a good one

## What the PRD said

The holder of a sync home's write lease may write once its restore succeeded (§7.9.5). It didn't say what becomes of that when a create attempt makes another instance or a restore begins again, what happens when the report of a restore is lost, or whether an agent upgrade waits for a push.

## What was done

That the restore succeeded is forgotten when a create attempt makes a new instance, and when a holder without unpushed changes takes the lease for a restore. It is forgotten once more as the new instance's agent joins, with the rest of the bootstrap: an earlier attempt's instance goes on until then, and can begin a run, restore the home or finish its bootstrap while the new one is made. The join revokes the earlier certificate, so nothing it does comes after. The new instance then has a bootstrap of its own, also when the create isn't recorded and a later attempt finds the instance. A server whose restore didn't finish holds nothing to push, so its cleanup or terminate destroys it and releases the lease.

The agent reports a restore that succeeded until the control server takes the report, within the step's time. A report that is refused fails the step.

An agent upgrade waits for a push under way, for at most 10 minutes. While it waits, a push of the interval is left to the next one, and the push before a stop or terminate still starts. One that comes once the upgrade is under way may be cut short, and the control server asks again.

§7.9.5 is updated.

## Why

The mark is kept per home, so it could describe the disk of an instance that was gone. A server that then failed kept what the new instance had as unpushed changes, and its next start pushed them over the stored home.

A lost report left a running server that never pushed, and whose stop released the lease without a push. The restore waits for the report rather than going on, as nobody would notice until the changes were gone.

An upgrade that cut a push short lost no files, since the stored manifest is replaced last, but it could spend a stop's tries. The wait has a limit so that an owner who stops the sync worker can't keep the old agent.

## What is left

One order still gives a new instance an earlier one's word, as it did before. The earlier instance runs again while the second create makes the new one, that create isn't recorded, as when the control server restarts, and the next attempt finds the new instance before its agent has joined. The provider must leave the earlier instance out of its list all along: with both listed, the attempt fails and asks for a terminate.

It would show up as a server whose bootstrap failed before its restore and that is kept, stopped, with unpushed changes it doesn't have; its next start would push its empty home over the stored one, which only a snapshot of the home brings back. When the earlier instance had finished its bootstrap, the server becomes `running` though its progress log has no step of its own and nobody can connect to it. The stored home is lost there too: the push of the server's stop fails, so the server is kept as unpushed, and its next start pushes the new, empty home.

A report the earlier instance's agent began before the join and finished after it is taken as well, since its certificate is checked when the request begins.

Both are #363. An instance is told apart only by the certificate its agent joins with, so closing this needs a record of which create attempt made the instance.
