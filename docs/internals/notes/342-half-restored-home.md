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

A later attempt that found an instance didn't know which attempt had made it, and what an earlier instance's agent began to send before the join was taken when it arrived after. Both are done with #363 ([note](363-create-attempt.md)).
