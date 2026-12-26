# #277 End a secrets refresh whose writer can't be collected

## What the PRD said

A refresh of the secrets has 2 minutes, and one runs at a time, the bootstrap's `secrets` step among them (§7.19.2). Nothing was said about a process that is still there when that time is up.

## What was done

The agent waits for `home-write` for up to 30 seconds after the time limit, or after a stop ended it, and then goes on without it. The refresh or the step fails, and the next one may start. A removal that is given up fails a refresh, while a start goes on and names the files that are left (#359). What the process was writing stays on the record as pending, as with a writer that was killed. The bootstrap's `secrets` step waits for a refresh under way only within its own time limit. §7.19.2 is updated.

The limit holds for every use of `home-write`: the home files (§7.9.2.1) and the removal of secret files too.

## Why

The owner can keep a killed process of theirs from being collected, by tracing it from another. The refresh then never ended and kept the lock on the secrets, so every later refresh was refused as busy, and a later bootstrap waited until its deadline. A refresh is what takes a revoked secret away from a server. The killed process writes no more, so going on without it is safe.
