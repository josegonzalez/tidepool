# #411 Keep agent messages complete when output is masked

## What the PRD said

§7.20.1 said that every value of a secret is masked wherever it stands. A home credential that is only a user name turned `/home/vera` into `/home/***`, also in the agent's own words.

## What was done

A value that equals the account's login stays in the path of the account's home. It is still masked everywhere else. §7.20.1 is updated.

The progress log says again what the agent was doing when a command failed, such as setting the account's login shell, and that a step ran out of time.

A read of the secret files that ends because it has only 5 seconds, as before an unmount, no longer keeps the next messages from reading them for 30 seconds.

## Why

The issue proposed not to mask a credential that equals the login at all. A script that prints a password that is the login would then have shown it, which tells whoever reads the log something new. The home's path tells nobody anything: its readers know the login, while `/home/***` told them that one of the owner's secrets is the login.
