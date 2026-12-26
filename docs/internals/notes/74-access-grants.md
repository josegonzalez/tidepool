# #74 Standing grants and just-in-time requests

## What the PRD said

§7.35.6 said that approval creates a grant until the requested duration ends, and that the profile then decides whether open sessions end after two warnings or go on while new ones are refused. It didn't say which hosts a grant for labels covers when the labels change, whether a session that goes on keeps sudo, what becomes of the user's own account, what a changed profile does to a grant, or who may end one early.

## What was done

A grant for labels covers the hosts that matched when it was requested, less those that no longer match. Under `continue` open sessions go on, but a connection whose account had sudo closes when that ends. A shorter maximum duration applies to the grants there are. The grant's user, an admin and whoever may approve for all of its hosts can end it early, which closes its connections also under `continue`.

`hosts.Service.Access` adds the grants to what permission sets give, so everything that asks what a user may do on a host follows them: the gateway, the menu and the accounts. A grant's end never waits for a job, as the rule goes by the time. Each minute the grants that ended are noted for each host, audited and told, so that the accounts they gave are ended.

A connection remembers the grant that let it in. Only that one lets it go on after its end, so an older grant for the same login can't keep a session open once an admin takes the standing login away. The user's own account stays while such a connection is open, which the account check asks the gateway for, so the connection closes once nothing is open on it: an idle one would keep the account for good.

Sudo is the account's and not a connection's. When a connection has the agent give it, or the user's access gains it, all of their connections to the account are marked as having it, and end with it.

Migration 0054 has the hosts of a grant in a table of their own, `access_grant_hosts`, instead of a `host_id` on the grant. Break-glass (#75) can use both tables with its own `source`.

§7.35.5, §7.35.6 and §10.1 are updated. Requests are in [74-access-requests.md](74-access-requests.md).

## Why

The user decided which hosts a grant covers, and that sessions go on under `continue` while sudo ends. Taking the sudoers line away ends no `sudo -i` that is open, so the connection has to close. Hosts that match later would be ones no approver saw. The rest follows what §7.35.4 does for standing access: a change of a profile applies at once.
