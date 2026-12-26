# #346 Direct access when the login shell can't be set

## What the PRD said

§7.12 said that the agent writes keys only for an account whose login shell it has made Tidepool's. It didn't say what happens to an account that had keys when that fails later.

## What was done

A failure to set the shell no longer empties the keys file. The agent first writes the keys and forwardings that both the last plan and the new one have, which ends the sessions when the new plan takes something away. Then it sets the shell, and only then it adds what is new.

While the shell isn't Tidepool's, the keys are held back under every policy: they are in the file as comments that start with `#held back: `, which sshd skips. Open sessions go on.

The agent reads its plan again with its backoff until the keys are in place, also when writing the keys file failed.

Three rare gaps in how a revocation ends what was open (#335) are closed too, described in that issue's note: a mosh session that waits to be resumed after the clock was set back, a disk so slow that the keys are written more than a few seconds after the account is noted, and a process of the account's whose monitor goes just as the agent looks.

Four things are left as they are. That the login shell can't be set shows only in the agent's log, not to admins: a heartbeat has nothing to carry such a failure in, so it would take a new field in the API, a place to keep it and one to show it. And after an owner's `chsh` their keys stay in use, with the shell they chose, until the agent reads its next plan, within 5 minutes while its tunnel is open. An agent from before this change, after a rollback, reads the keys held back as comments: it doesn't know of them, so one that is taken away meanwhile doesn't end the sessions it opened. And plans are applied one after the other, so when a key is taken away while an earlier plan's `usermod` waits for the account files, its open sessions end up to 2 minutes later; the key itself logs nobody in meanwhile, as it is held back.

PRD section updated: §7.12.

## Why

An owner who ran `chsh`, or a `usermod` that found the account files locked, had all their direct sessions ended, because an empty keys file looks like a revocation.

Setting the shell can take two minutes when the account files stay locked. A key that was taken away must not log in, or keep a session open, for as long.

With a shell such as bash, a direct login reads the user's own files before the recorder runs, so the keys can't stay in use. That holds for the policy `off` too: §7.12 has sessions fail closed there, as the session would be unknown to Tidepool.

The keys that are held back have to be on disk. The next agent compares a plan with the keys file to find what was taken away, and without them a key that is deleted while the agent restarts would leave its sessions open.
