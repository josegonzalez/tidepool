# #293 end a guest with many uids in few helper runs

## What the PRD said

The kill helper ran once for each uid of an ended account that a process held. It took that uid as its effective uid and a spare one as its real and saved uid, had 10 seconds, and refused a uid no guest's file names.

## What was done

One run of the helper takes up to 128 uids, one after the other. Its real uid is the spare one, as before, and its saved uid is root's, since a process that gave root's uid up everywhere can't take another. Only the thread that signals takes the uids; the process's other threads stay root's. It goes back to root's effective uid between two uids, and signals nothing until it has read back that it has the next one. The 10 seconds are for the whole run. The server's lock is taken, and the spare uid picked from a fresh reading of `/proc`, once for each run. The account's own uid comes first, and the others are in a new random order each time they are killed. The spare uid is never one a guest's file names: the agent doesn't pick it, and the helper refuses it. The PRD's "Losing access" (§7.17.1) says so.

The helper reads the guests' files once, before it gives up anything, and checks every uid against them. It skips one they don't name, kills the others' processes and then fails, so the end isn't clean. Refusing the whole run would have let the account's own processes live when its subordinate uids couldn't be noted, as on a full disk, where only those uids' runs failed before.

## Why

Each run reads all of `/proc` and starts a process. In a Debian 12 container on an arm64 Mac, an end with one process under each uid took:

| Uids | Before | After | Helper runs before | Helper runs after | Lock held at most, before | Lock held at most, after |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 12 ms | 17 ms | 2 | 2 | 6 ms | 9 ms |
| 100 | 708 ms | 25 ms | 101 | 2 | 14 ms | 15 ms |
| 1000 | 11.6 s | 0.3 s | 1001 | 9 | 23 ms | 43 ms |

All uids in a single run would keep the server's other guests waiting for longer the more uids there are, and a spare uid picked once for several runs could be given to a service by systemd between two of them.

What one process with many uids changes for a guest's processes:

- They still can't signal or trace the helper. Linux compares the sender's real and effective uid with the target's real and saved uid, which are the spare one and root's, and tracing takes all three. The other threads have only root's. In a test run as root, by `mise run test:root` and in CI, the helper waits at each of 10 uids while that uid's process tries to kill, stop and trace each of its threads. With the guest's uid as the helper's real or saved one instead, the test fails.
- A process under the uid the helper has at the moment can lower its priority and choose its CPUs, as before. The helper undoes that each time it is back at root's effective uid. For that the slowed thread needs a CPU, so one of its other threads, which a guest's process can't slow down, undoes it every 10 ms too. Without `CAP_SYS_NICE`, as in a default Docker container, only the slowed thread may, and only for its CPUs. A run that takes 10 seconds is ended, the other runs go on, and the new order each time keeps the same uids from being shielded by the one that does it.
- A run that is ended halfway has killed the uids before. The processes of the one it was at may be stopped and not dead, as before, and the rest are untouched. The run counts as failed, and the next one gets every uid that a process still holds.

The uids are one thread's because Go otherwise has every thread of the process take them, and waits for each to get a CPU. Beside 128 busy processes on 2 CPUs a run for their uids took 24 s that way, and takes 1 to 1.6 s now. Slowed at its first uid of 41, beside 40 busy processes on the CPU it was pinned to, a run took:

| Slowed by | All threads, nothing undone | All threads, undone between uids | One thread, as it is now | One thread, without `CAP_SYS_NICE` |
| --- | --- | --- | --- | --- |
| Pinning | 4.2 s | 26 ms | 19 ms | 52 ms |
| Pinning and nice 19 | ended at 10 s, gone after 14 s | ended at 10 s, gone after 17 s | 16 ms | 49 ms |
| Pinning and the idle class | not measured | not measured | 16 ms | 51 ms |

Undoing it between uids alone didn't help in the second row, since going back to root's uid already took that long. These are medians. In an earlier version without the 10 ms thread, one run of three in a container without `CAP_SYS_NICE`, pinned and in the idle class, was ended at 10 s and gone after 17 s, so the limit can still be reached there. On kernels before 6.6 a thread slowed with the idle class keeps what it owes the scheduler after its class is given back, so with every CPU busy a run can still reach the limit with `CAP_SYS_NICE` too; this wasn't measured, and the runs above had free CPUs. A run that reaches it is reported as failed and tried again.
