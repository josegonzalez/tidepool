# #359 Give up on a dotfiles run that doesn't end

## What the PRD said

A run of the owner's dotfiles has 10 minutes, one runs at a time, and an upgrade of the agent waits for it (§7.20.1). Nothing was said about a command that is killed and is still there. After a sync worker the agent gave up on, no other restore or push started until that worker was gone (§7.9.5).

## What was done

The agent waits for a command for up to 30 seconds after its time was up, or after a stop ended it, and then goes on without it. The run fails or ends as any other that ran out of time, the next one may start, and an upgrade may go on. The bootstrap's `dotfiles` step waits for a run the owner asked for only within its own 10 minutes; its home then keeps waiting for the dotfiles.

A refresh of the secrets that can't remove the files of refs no longer set, as when that process was left, now fails and names them. It succeeded before, with the files listed as not removed. The new values are in place all the same. At a start the step still succeeds, so that a file that can't be removed doesn't keep the server down. A single file the remover looked at and left, as one that changed since, doesn't fail a refresh, as before.

Reading the secret files for masking has 5 seconds a file and 20 in all instead of a minute, leaves out what isn't a regular file, and holds nothing else up meanwhile. While a file is there and can't be read, what a command prints is left out of the progress log, with the reason in its place, and the file is read again for the next line, or 30 seconds later when reading it took too long. Until now a list that was cut short was kept as if it were whole, and the secrets missing from it weren't masked for as long as the agent ran. The agent's own words about a step stay, and what a bootstrap step's command printed goes to a file in the agent's state folder that only root can read, as it may say why the home can't be read. The agent's log, which more accounts may read, only names the file. A file that is gone, or holds no text to mask now, is looked at again each time, as its home may only not be mounted yet, and doesn't leave anything out.

The agent logs a warning for each process it goes on without, its own commands and the sync worker among them.

Unmounting what a failed mount script left had no limit, so a mount whose server doesn't answer held up the bootstrap and a stop. It has 30 seconds now.

The next restore or push now starts 30 seconds after the agent gave a sync worker up, also when that worker is still there. This changes what #321 did.

§7.9.5, §7.19.2 and §7.20.1 are updated.

These are the agent's waits for a process, and the most each takes once the process was killed:

| What runs | As | Its limit | Then waited for |
| --- | --- | --- | --- |
| Dotfiles, install command and setup script of the owner | owner | 10 minutes a run | 30 seconds |
| Clone of the server's repository | owner | 15 minutes | 30 seconds |
| Devcontainer build and start | owner | 30 minutes | 30 seconds |
| Reading a container the owner started, removing a failed clone | owner | a minute | 30 seconds |
| Reading secret files for masking | owner | 5 seconds a file, 20 in all | 2 seconds |
| `home-write`: home files, secret files and their removal | owner | the step's, the refresh's or a minute | 30 seconds (#277) |
| Sync worker: restore and push | owner | the step's, or 10 minutes for a final push; none for a push of the interval | 1 second, and 30 before the next worker |
| Sync worker that answered, but doesn't exit | owner | 5 seconds | 30 seconds |
| Mount and unmount scripts of a network home, the template's setup script, account tools, `docker` for the devcontainer, and the agent's other commands | root | the step's or the command's | 30 seconds |
| `umount` of what a failed mount script left | root | 30 seconds, also after a stop | 30 seconds |
| Putting back the first port users may bind, once `sshd` started over (`lowerLimit`) | root | none, also after a stop | not killed |
| `docker` for a connection to the devcontainer, `version` of a new agent binary | root | 10 seconds | no limit |
| `usermod` for the login shell as the plan's keys are applied | root | none | not killed |

The wait counts for each command. A dotfiles run whose time is up may still look at the home and remove a half made clone, so with each of those processes traced it can end about 2 minutes after its limit.

A push of the interval still has no limit: a worker its owner stops with `SIGSTOP` isn't killed, and the final push after it waits for it and fails at its 10 minutes. That is left for #372, as a limit also cuts short a large first push.

The agent waits at most 5 seconds for the `sshd` processes a revocation ends, and tries a guest's processes a fixed number of times. It isn't their parent, so it only looks whether they still run.

## Why

The owner's own command can let another process of theirs trace it. Killed then, it can't be collected until the tracer is gone. Tried with a real process, the run stayed under way and held off an upgrade for as long as it was traced, and an upgrade may be what brings a security fix to the server. A killed process runs nothing any more, so going on without it is safe. The exception is one stuck in a system call, as a write to a network filesystem: it may still finish that one call.

A named pipe in a secret file's place held up its reader until the time limit, and a traced reader for as long as it was traced. The lock on what is masked was held meanwhile, which refreshes, removals and dotfiles runs need. The read's limit comes on top of the refresh's own 2 minutes, and all of it must end before the control server takes the refresh for lost after 4.

The same reason holds for a sync worker: with one that was never collected, no push would have started again, so a terminate that needs one would only have worked as a forced one.

The commands that run as root can only be traced by root. An owner with `sudo` can do that, and could as well stop the agent, so the last three rows of the table are left as they are.
