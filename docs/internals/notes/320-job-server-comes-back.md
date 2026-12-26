# #320 A job's server that comes back

## What the PRD said

§7.31 said a job's server counts toward the job quotas and not the server ones, and §7.9.5 that a terminate whose push keeps failing puts the server back. Neither said what a server is that comes back after its job ended.

## What was done

When a terminate puts back the server of a job that has ended, the server becomes an ordinary one in the same transaction, running, stopped or failed. So does one its owner starts after the job ended. A start checks the server quotas; a server that is put back isn't held to them. One put back running or bootstrapping counts toward them at once, and a stopped or failed one once it is started. `sync.attention` and the server's events say what happened.

A server put back while its job still runs stays the job's, which terminates it again as it ends. The check that terminates leftover job servers asks again, in the transaction that terminates, whether the server is still a job's.

§7.31 of the PRD was updated.

## Why

Such a server counted toward neither the concurrent servers nor the concurrent jobs of its owner, and a `stop` quota didn't stop it. The issue decided that it is put back even past a quota, since the changes that weren't pushed exist only there.
