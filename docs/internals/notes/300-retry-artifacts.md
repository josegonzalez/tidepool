# #300 A job loses its artifacts when one session fails

## What the PRD said

§7.31 said a read of a job's artifacts takes at most 5 minutes, and that the session that reads them is opened again before they are given up when the gateway refused it. It didn't say what happens when the session can't be opened or ends without an exit status, which gave the artifacts up at once, nor what the 5 minutes cover when there is more than one try.

## What was done

A session that can't be opened, is refused or ends without an exit status is followed by another one, with the bound that following a job's command has: ten failures in a row, with waits of 5 to 30 seconds. Each try reads the artifacts from the start, and what a failed one left on the disk is deleted, also after a control server that was killed. The 5 minutes cover the whole collection: every try, the waits between them, and the wait for an agent that isn't connected. Artifacts that are too large, a disk below its reserve, a cancel, a lapsed sign-in and a `tar` that failed are final, as before.

Artifacts that were recorded are never read again: a job whose end wasn't saved after them, as when the control server stopped in between, only ends. What a server says of a failure is cut to 300 bytes and cleaned of control characters before it is logged, stored or shown.

The gateway reads a job's owner again once the session's connection counts as theirs, and refuses a disabled one, which ends the tries. A session ended by a signal now has no exit status (`WebSession.Exit`), as it was documented; it was given 128 and the signal's number, like a command that failed.

§7.31 of the PRD was updated.

## Why

The issue set what is tried again and the bound. The limit covers the whole collection rather than each try so that a server doesn't stay up, and cost, longer than it did: ten tries of 5 minutes each would be close to an hour. The retries themselves wait 195 seconds in all, so they fit. The price is that a read that fails late has less time left for the next one.

The gateway took a job's user as already checked, so a try after they were disabled would have opened a new session as them. Reading them after the connection counts as theirs leaves no gap: a disable before the read is seen by it, and one after closes the connection.
