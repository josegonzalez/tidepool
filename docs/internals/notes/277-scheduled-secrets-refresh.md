# #277 Refresh running servers' secrets on a schedule

## What the PRD said

§7.19.2 said nothing refreshes a server's secrets on its own: a rotated secret reached a running server only when its owner asked. It also said a refresh that fails while it writes the files leaves the variables as they were.

## What was done

A template has a new key, `secrets.refresh_interval`, from 15 minutes to 7 days and off by default. The control server starts the refreshes over the agent's existing `secrets` stream, for running, claimed servers whose owner isn't disabled, with up to 10% of random delay. They aren't counted against the owner's 6 a minute, and a refresh of the owner's that succeeds or a start restarts the interval. The key isn't a policy field: as with secret refs, a server follows the version it was made from.

A refresh that fails leaves the values as they are and is tried again at the next interval. The progress and audit logs get only the first failure and the recovery, plus a line when the set of skipped refs changes. After 3 failures in a row the server's page warns its owner and "Needs attention" lists the server. An agent that is busy or away, as during an upgrade, is asked again for 5 minutes before that counts as a failure. The server's page, `tidepool info` and the API show when the secrets were last fetched.

The names of a server's secrets and stores, which the `secrets` lines of the progress log hold, and its `home_seed` lines for a home file that holds a secret, are now shown to its owner and admins only. Someone the server is shared with sees the step's status.

Vault stores with a stored `secret_id` may be used with an interval. Tidepool can't see whether the `secret_id` has limited uses, so the warning on the store's and the template's pages is shown for every such store. Such a store can't take users' refs (§7.19.4), so only templates' refs count.

A write of the secret files that fails no longer ends the step or the refresh there: the variables are still replaced and the files of removed refs removed. A home seed that fails now counts as its own only the files its writer says it wrote, so the others stay on the record that removals go by.

§7.2, §7.19.2, §7.19.4, §10.1 and §14.6 are updated.

## Why

A refresh of the owner's that failed would otherwise have held the scheduled one back for as long as they repeated it. The user chose the limits of the interval, that stores with a limited `secret_id` are allowed with a warning, and what happens after failures. The owner's processes can make every write of the secret files fail, which would have kept a revoked variable on the server for as long as they liked, and a schedule makes that matter more, as nobody watches it.
