# #487 Release the volumes of a removed server

## What the PRD said

Remove, on "Needs attention", marked the server `terminated` and deleted its provider state (§7.34.3). It said nothing about its volumes or its sync home's write lease. A start already running for the server wasn't cancelled.

## What was done

A removed server with volumes is `terminating`, and its terminate job ends it once the provider said twice, at least 30 seconds apart, that the instance is gone. The job stops and destroys no instance. Then the volumes are detached and released as at the end of any terminate: data volumes get their expiry, and a temporary copy of a home is deleted with its changes. A server without volumes is `terminated` at once, as before. The write lease is released with the removal.

A removal is refused while a job runs for the server, since a cleanup or a claim could still destroy the instance.

If the instance is there after all, the job says so and goes on trying. An admin can force the terminate, which destroys the instance. The terminating server's error marks it as removed, and a forced terminate clears it.

§7.9.5 and §7.34.3 say so.

Limits:

- While the volumes are held, a new server gets what its template gives a second server: with `fresh`, the default, an empty home of its own.
- A provider that is deleted or never answers keeps the server `terminating`, with its volumes, as for any terminate. Forcing it doesn't help.
- Nothing is done for servers that were removed before this change, as Tidepool has no release yet. The owner's next server in the provider and region takes the home, and one with the removed server's name its data volume; terminating those releases them. A copy of a home has to be deleted at the provider by hand.

## Why

A removed server's volumes stayed attached to it for good: they couldn't be deleted or given to another user, and offboarding its owner never finished. The owner's next server got the home at once, though, even when the provider was wrong and the first machine still wrote to it. The user decided that the volumes are free only after the provider was asked twice.
