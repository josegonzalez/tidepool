# #321 End what writes into the home before a stop's push

## What the PRD said

A stop or terminate ended a secrets refresh before the home was unmounted or pushed for the last time (§7.19.2), while a run of the dotfiles already under way went on during the push (§7.20.1). Nothing was said about an apply of the home files (§7.9.2.1), a bootstrap run (§7.4.1), how long the agent gives a push, or a run whose network home isn't mounted.

## What was done

Before a sync home's final push and a network home's unmount, the agent ends a run of the dotfiles, a secrets refresh, an apply of the home files and the bootstrap run, waits for them, and starts none meanwhile. The commands of a dotfiles run get `SIGTERM`, and `SIGKILL` 5 seconds later. The push has a limit of 10 minutes on the agent too, whether or not its worker ends. The wait for what writes into the home has one of 30 seconds, after which the agent pushes or unmounts without it, and so has the wait of a bootstrap run for the one before it. A dotfiles run and an apply check that a network home is mounted. An upgrade waits for an apply, as for a dotfiles run.

The control server writes the end of a run or a refresh to the progress log as the server begins to stop, with the reason, since the agent's own report comes once the server no longer has the run. It writes nothing of one whose end never came and that is over by its own limit.

`home-write`, which writes the home files and the secret files, is asked to end first too, and removes the file it was writing. One that was killed leaves its temporary file, so the next write into that directory removes those that are 15 minutes old, and a sync home never pushes or restores one.

A bootstrap that was ended isn't taken up where it was: the control server forgets the run as the server begins to stop, and the agent reads its plan again after the push. A server that goes back to `bootstrapping` after a terminate whose push kept failing gets a new run with all of its steps. It now holds its home unpushed, so that run pushes what the server has instead of restoring the stored home over it. The control server tells the agent to read its plan as the server goes back, so the run doesn't wait for the agent's next look at it. When the agent can't read its plan, the bootstrap deadline marks the server failed.

§7.4.1, §7.9.2.1, §7.9.5, §7.9.6, §7.19.2 and §7.20.1 are updated.

## Why

What is written during or after the push is missing from the pushed home, or comes into it half written. Refusing new runs until the push is over needs the limit: without one, a sync worker its owner stopped would keep refreshes refused, and a revoked secret in place.

The owner can keep a killed process of theirs from being collected, by tracing it from another, and the agent would wait for it for as long as they do. It runs nothing any more, so going on without it is safe. A second sync worker beside it isn't started all the same.

What goes on during a push are processes the agent can't tell from the owner's others, which may write into the home until the server stops as they always could: a daemon in a session of its own, and one that an earlier command of a dotfiles run left in the background, since each command of a run has a process group of its own and only the one under way is ended.

The leftover of a killed write is judged by its age, against a file just written beside it, since another server that mounts the same network home may be writing one.

One narrow case stays: `SIGKILL` goes to the command's process group after the group was last seen, and a group whose number was used again in between would get it. The number is free only once every process of the group is gone and collected, so the kernel must give it out again within the 20 milliseconds between two looks. A user can run the process ids forward to just before it in advance, so only that last step has to fall in the window, which stays very unlikely. Keeping the command's own process uncollected until then would rule it out, but a group with an uncollected process in it can't be told from one that still runs without reading `/proc`.
