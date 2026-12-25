# #293 end a guest with many uids in few helper runs

## What the PRD said

The kill helper ran once for each uid of an ended account that a process held. It took that uid as its effective uid and a spare one as its real and saved uid, had 10 seconds, and refused a uid no guest's file names.

## What was done

One run of the helper takes up to 128 uids, one after the other. Its real uid is the spare one, as before, and its saved uid is root's, since a process that gave root's uid up everywhere can't take another. It goes back to root's effective uid between two uids, and signals nothing until it has read back that it has the next one. The 10 seconds are for the whole run. The server's lock is taken, and the spare uid picked from a fresh reading of `/proc`, once for each run. The uids are in a new random order each time they are killed. The PRD's "Losing access" (§7.17.1) says so.

The helper reads the guests' files once, before it gives up anything, and checks every uid against them. It skips one they don't name, kills the others' processes and then fails, so the end isn't clean. Refusing the whole run would have let the account's own processes live when its subordinate uids couldn't be noted, as on a full disk, where only those uids' runs failed before.

## Why

Each run reads all of `/proc` and starts a process. In a Debian 12 container on an arm64 Mac, an end with one process under each uid took:

| Uids | Before | After | Helper runs before | Helper runs after | Lock held at most, before | Lock held at most, after |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 12 ms | 16 ms | 2 | 2 | 6 ms | 9 ms |
| 100 | 708 ms | 44 ms | 101 | 2 | 14 ms | 34 ms |
| 1000 | 11.6 s | 0.3 s | 1001 | 9 | 23 ms | 50 ms |

All uids in a single run would keep the server's other guests waiting for longer the more uids there are, and a spare uid picked once for several runs could be given to a service by systemd between two of them. With 256 uids a run the lock was held for up to 163 ms.

What one process with many uids changes for a guest's processes:

- They still can't signal or trace the helper. Linux compares the sender's real and effective uid with the target's real and saved uid, which are the spare one and root's, and tracing takes all three. A test run as root (`mise run test:root`) has a process under each of 20 uids try to kill, stop and trace the helper throughout. With the guest's uid as the helper's real one instead, the same test sees the helper killed.
- A process under the uid the helper has at the moment can lower its priority and choose its CPUs, as before, but that now lasts for the rest of the run. In a test, 40 busy processes on one CPU made a run take up to 0.36 s instead of about 10 ms. A run that takes 10 seconds is ended, the other runs go on, and the new order each time keeps the same uids from being shielded by the one that does it.
- A run that is ended halfway has killed the uids before. The processes of the one it was at may be stopped and not dead, as before, and the rest are untouched. The run counts as failed, and the next one gets every uid that a process still holds.
