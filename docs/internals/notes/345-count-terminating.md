# #345 Count the time a terminate can't push

## What the PRD said

A server's hours and cost counted while it was `bootstrapping`, `running` or `stopping` (§7.21.2), so not while its terminate tried to push its sync home, for up to 15 minutes. A `stop` cap stopped running and bootstrapping servers only (§7.21.1).

## What was done

A terminating server counts while its sync home is still to be pushed. The count ends when the push succeeded, before the provider is asked to destroy the instance. A terminate that has nothing to push ends it at once, as before. A failed server counts while its terminate tries to push too.

A server past a `stop` cap whose terminate is trying to push stops when the push keeps failing, as after a system terminate, instead of going back to the state it was in. The push still gets its 15 minutes, so no work is lost. The cap is audited as `vm.stop` when it is reached, with the quota as its reason and `if` saying that it depends on the push.

A server that was stopping when its terminate began goes back to stopped, and so does one whose restore was reported only afterwards. The provider is now asked to stop the instance first: the stop may never have got that far, and a machine that runs on as stopped isn't counted. A stop that fails holds the server up no longer than the machine is there: when the provider says it is gone or stopped, the server is stopped all the same, and with a provider that can't stop one it goes back to running, where it counts. An admin can now force a terminate that is under way and still tries to push.

§7.9.5, §7.21.1 and §7.21.2 are updated.

## Why

The machine runs while the push is tried, and its owner can make pushes fail and terminate again each time the server is put back, and so run mostly uncounted and out of reach of a cap.

The count ends with the push rather than once the provider was told to destroy the instance: from there the server never comes back, its agent's certificate is revoked, and what the provider takes isn't the owner's doing. So a terminate whose push succeeds costs the time of the push, usually seconds.

## What is left

The volumes are detached before the instance is destroyed, and a detach that fails is tried again without end. A provider that refuses to detach a volume in use so keeps the machine running after the count ended. That is #361.
