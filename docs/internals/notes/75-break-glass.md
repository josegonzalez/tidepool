# #75 Break-glass access and reviews

## What the PRD said

§7.35.7 said that a user with the permission gives themselves access without approval where the profile allows it, that admins are alerted on every channel, and that an admin reviews each use. It didn't say which logins, how sessions are recorded where the profile records less, who reviews a lone admin, what a review shows, what API tokens can do, or any limits.

## What was done

A break-glass grant is a row in `access_grants` with the source `breakglass`, so the gateway, the accounts and the end of a grant treat it as any other. `hosts.Caller.mayHave` asks at each read whether the user may still have what a grant of that source gives. A source this release doesn't know gives nothing.

`breakglass_reviews` (migration 0059) has the reason, the token's name and what the reviewer said. It is written in the transaction that makes the grant, as are the audit entries and the line in the admins' activity feed, so no access is given without them.

`hosts.Access.Recording` says how a login's sessions are recorded. The recording asks for it when a session starts, with the user, whom `recording.Options.Lookup` now gets too, and the gateway when it checks its open connections. A session of someone who may not log in any more is refused there as well.

A host in the API has `can_break_glass` for the caller, for what `can_request` lists. `GET /api/breakglass` isn't in the PRD's first table: a user has to be able to see what became of their review once the grant is over.

`recording.TargetInfo.AllInput` has the input of sessions without a terminal recorded. Only a login that depends on break-glass sets it, so an ordinary `output_input` profile records what it did before. Input is written to the recording before it goes to the host, so a slow disk slows the sender down and nothing is lost, and there is no limit on its size but the free disk space, which ends recorded sessions as always (§7.15.2). What a file transfer sends before it is known to be one is held, up to 1 MiB, and recorded if it isn't one. Input that isn't UTF-8 is written as `\xNN`, which a cast can hold, so a recording of binary data is several times its size. The environment variables a client sends are written as lines of input before the first one, as `env "NAME"="value"`, so the search for input finds them too. Those before the session starts are kept, within a bound, until it is known whether they are to be recorded; past the bound only a session that depends on break-glass is refused. Those of a recognised file transfer aren't recorded, as it has no recording.

A review's session counts are read only for a single review, before the transaction that completes it: counting goes through all of the user's sessions. The admins who were made none come from the audit log, where `user.disable` and `user.proxy_unlink` now say `admin_lost` when the user was an admin.

The commands are `breakglass`, `access reviews`, `access show-review` and `access complete-review`. The test of the command names refuses `access review` beside `access reviews` and `access revoke`, as too easy to confuse. `breakglass` lists the hosts it is for and what breaking the glass brings, and asks before it does, since an alarm by mistake costs the admins time. The hosts come from `POST /api/breakglass/check`, which runs the checks of the real request: what a host lets the caller ask for doesn't say where they have the login already and are covered too. The command sends the ids of the hosts it showed (`host_ids`, as `access approve` does), so a host that takes the name or comes to match the labels while the question is open isn't included. An access request takes them too.

A channel on which nothing starts has no recording, so what could reach the host's log from it is refused (§7.35.7). The terminal's name and the environment aren't, since sshd doesn't log them at its default level; on a host whose operator set `LogLevel` to one of the debug levels it may, and Tidepool then has no trace of them.

`hosts.Service.OnBreakGlass` is where the messages to admins (§7.32) will start; nothing uses it yet. The card on the "Needs attention" page is #77's. Its API has the open reviews.

§7.35.7, §10.1 and §13 are updated.

## Why

The user decided that break-glass gives only what one could request, that it works before there are notifications, that a lone admin reviews their own use, and that recording is always full. A session that is open when the account gets sudo could use it without being recorded in full, so its connection closes. That goes for `output_input` too, also with a terminal: the environment and long commands it was given aren't in its recording, and one rule for all is easier to rely on. The recording says `gateway.PolicyEverything` for a session it records in full, which ranks above the profiles' policies. A connection with a forward closes too, since nothing records its content. We chose the rest, which §7.35.7 names.
