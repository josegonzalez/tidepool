# #346 Direct access when the login shell can't be set

## What the PRD said

§7.12 said that the agent writes keys only for an account whose login shell it has made Tidepool's. It didn't say what happens to an account that had keys when that fails later.

## What was done

A failure to set the shell no longer empties the keys file. The keys and forwardings that both the last plan and the new one have stay, and nothing is added. What the new plan takes away goes at once and ends the sessions, as ever.

When the shell isn't Tidepool's after the failure, and the policy has sessions recorded, the keys are held back: they are in the file as comments that start with `#held back: `, which sshd skips. Open sessions go on.

The agent reads its plan again with its backoff until the keys are in place, also when writing the keys file failed.

A periodic push of a sync home has a limit of one hour.

Three rare gaps in how a revocation ends what was open (#335) are closed too, described in that issue's note: a mosh session that waits to be resumed after the clock was set back, a disk so slow that the keys are written more than a few seconds after the account is noted, and a process of the account's whose monitor goes just as the agent looks.

PRD sections updated: §7.12, §7.9.5.

## Why

An owner who ran `chsh`, or a `usermod` that found the account files locked, had all their direct sessions ended, because an empty keys file looks like a revocation.

With a shell such as bash, a direct login reads the user's own files before the recorder runs, so the keys can't stay in use when sessions are to be recorded. With the policy `off` there is no recording to skip.

The keys that are held back have to be on disk. The next agent compares a plan with the keys file to find what was taken away, and without them a key that is deleted while the agent restarts would leave its sessions open.

A sync worker runs as the owner, who can stop it, and pushes wait for one another. A push that is cut short loses nothing, since the next one skips the files that are stored already. An hour leaves room for one large file on a slow connection.
