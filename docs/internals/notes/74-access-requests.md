# #74 Access requests and approvals

## What the PRD said

§7.35.6 said that a user asks for a login with a reason and a duration, that the profile says who approves and how many must, and that nobody approves their own request. It didn't say which logins can be asked for, who sees a request, what counts when hosts, profiles or approvers change while it waits, what API tokens can do, or any limits.

## What was done

A new permission entry, `request_access`, names the logins a user may ask for. On a host without standing access those of `host_logins` count too. Anything else is refused at once.

A request keeps the hosts that matched when it was made, in `access_request_hosts`, instead of a `host_id`. At each decision everything is read again: the hosts, their labels and profiles, what the requester may ask for, and which of the approvers may still approve. A grant is checked against what its user may ask for as long as it runs, so removing the entry ends it.

`access_approval_hosts` keeps the hosts each approval was for, so that a host its approver was never shown isn't covered, and whether they acted as an admin. An admin's `vm_control` token goes by their permission sets, and its approval mustn't count as an admin's later.

An API token that someone else made for the user can't ask or decide. `Principal.TokenBy` is new for that.

A host with `gateway_only` whose profile has no standing access is now closed like any other. It wasn't while there were no grants (`no_standing_access`, which is gone from a host's `enforcement`). The agent's plan also names users who may only ask for their own account.

Asking is limited to 30 requests an hour besides the 10 pending ones, as every request will tell its approvers once there are notices.

Users are read outside the transaction that reads requests and hosts. Both come from the same four connections, so a reader that held one while waiting for a second could block all others.

`hosts.Service.OnRequest` is where the notices to approvers (§7.22) will start; nothing uses it yet. The pages are #77's. Until they exist requests are made with `tidepool access` or the API. The CLI also has `access show`, `access grants` and `access revoke`, which the PRD didn't list, and a host in the API has the caller's logins under `access`. Those are what the gateway would allow, which doesn't look at API tokens, so an admin's are the same with any token. What can be asked for goes by the token.

`access approve` shows the request and asks before it approves, since a requester can describe it as something else. Reasons are printed in quotes, after the hosts, with their whitespace collapsed, so that they can't pass for lines of Tidepool's.

§7.26.3, §7.26.4, §7.35.4, §7.35.5, §7.35.6, §10.1 and §13 are updated.

## Why

The user decided that only logins an admin allows can be asked for, so that approvers aren't asked for what nobody meant to give, and that a request covers the hosts its approvers saw. An approval that outlived its approver's role would let someone who was removed still open a host. Two approvals mean two people, which a token made by an admin for a colleague would get around. An admin can still invite a second account for themselves or change the profile, but both are audited.
