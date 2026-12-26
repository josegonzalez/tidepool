# #361 End a terminate whose volume can't be detached

## What the PRD said

A terminate detaches the volumes before it destroys the instance, and its job retries until it succeeds (§7.4.5). Nothing was said about a detach that keeps failing.

## What was done

When a detach fails, a terminate or the cleanup of a failed server has the provider stop the instance and detaches the volume again, in the same attempt. The volumes are detached from every instance that the terminate destroys, also those that only `list` shows, as a create that got lost may have left one with the volumes attached.

When `status` says in two attempts in a row that the instance is gone, and `list` doesn't show it either, the terminate goes on although the detach fails. The provider is still asked for each volume, so that its own record doesn't keep the volume attached to an instance that is gone. A provider without `list` has only the two attempts. They are at least 30 seconds and at most 10 minutes apart, also when a cleanup saw the first and a terminate the second, and any sign in between that the instance is there, or a call that fails, starts over.

No instance is destroyed while a detach from one that isn't gone fails. The job then goes on trying, and an admin sees it as stuck (§7.34.2). A provider without `stop` leaves the instance running meanwhile, which isn't counted. §7.3, §7.4.5 and §7.21.2 say so. §7.3 also says that detaching a volume that isn't attached succeeds, as a retry asks for it again.

## Why

The detach was tried again without end. The owner of a volume in use kept a machine running uncounted, and after three failed detaches in a row the provider counted as degraded for everyone.

A stop ends what uses the volume. It is asked for only after a failed detach, so that an ordinary terminate makes no further call. Destroying the instance anyway would always end the terminate, but a provider may delete the volumes attached to an instance along with it, and nothing in the contract forbids that.

One terminate normally no longer has the provider count as degraded. Several at the same moment, whose detaches all fail, still can for a short while.
