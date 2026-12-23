# #52 Warnings and in-session notices

## What the PRD said

§7.7.2 said warnings come 15 minutes and 1 minute before the idle and lifetime actions, and §7.22 listed in-session messages before a stop or terminate, before a pause expires, and before a session's max duration. §7.7.2 left the notices before an action, and the warnings of actions that came due while the control server was down, to §7.22. The PRD didn't say how a warning reaches a session, whether it shows in the UI or the API, how it survives a restart, or what happens to an action whose deadline is nearer than its first warning.

## What was done

The timers send a warning at each of the template's warning times before the idle action, the lifetime action and a pause's end. Sent warnings are kept in the new `vm_warnings` table (migration 0026), keyed by server, reason (`idle`, `lifetime` or `pause`), deadline and warning time, so a warning is sent once, also across restarts, and a deadline that moves arms the warnings again. Rows of a deadline that moved are dropped by the next check, and those of servers no longer running or stopped by every check.

An action never runs before its first warning. When its deadline is nearer than the longest warning time, as after the control server was down, the warning is sent at once and the action runs that long later. When several of a timer's warnings are due at once, only the nearest is sent, and the others are recorded as sent. The transaction that runs an action still checks the timer's own deadline, so a session that opened meanwhile holds it.

A few rules the PRD was silent on. An idle warning is sent only when the idle action runs before the lifetime action, since the lifetime action wins when both have passed. A pause's warnings are sent only for a running server, only at warning times shorter than the pause, so a 10-minute pause gets no 15-minute warning, and not when an idle or lifetime action runs as the pause ends, whose own warning says more. A pause that ends after a timer would have passed now holds that timer until the pause's end even after the pause is removed early, so the warnings sent for the pause's end aren't undone by the timer jumping back into the past.

Each warning is written into every SSH, mosh and web terminal session the gateway carries to the server, as a `tidepool: <server> stops for being idle in 15 minutes` line on stderr, and isn't recorded. Subsystem sessions (sftp) and the mosh bootstrap get none. The control server also opens a new `notice` stream on the agent's tunnel, which the agent writes to the terminal of each direct session through a new notice frame of the session protocol; file transfers get none. An older agent refuses the stream, which is logged at debug level, and an agent whose tunnel is down misses the warning.

Each warning adds one lifecycle entry to the activity feed (action `vm.warning`, `warning  stops for being idle in 15 minutes`), and no audit entry. A hook (`vms.Service.OnWarning`) carries each warning to the gateway and the agent, and is where integrations (§7.32) will take it.

The pending warning, from the first warning until the action runs or the deadline moves, is `warning` in the server's API (detail, list and action answers) and a `warning` event on the server's stream, which also says when it ended. `tidepool info` prints a `Warning:` line and `tidepool list` adds it to the state column. The server's page and home card show a banner with Pause and Extend buttons where the viewer may and the template allows, and the timer's chip turns amber once warned and red in its last minute. The servers' stream (`/ui/vms/stream`) now also carries warning events, so the cards reload when a warning is sent or ends. The uitest build gained `POST /test/timers` to run the timers at once.

The banner's Pause asks for as long as is allowed. Its Extend extends by an hour, or what `extend.max_total` leaves when that is less. Neither shows where the template turns pausing or extending off, even for an admin, whose override stays with the timers card's forms.

The max-duration warnings of #47 are unchanged.

PRD sections updated: §7.6.2, §7.7.2, §7.8, §7.12, §7.22, §10.1, §13.2, §13.11, §14 (live updates) and §14.3.

## Why

The user chose that the gateway writes the notice into the sessions it carries and the agent into direct sessions, so every kind of session gets it, and a banner with Pause and Extend buttons on the server's page and home card that updates live, plus a feed entry. The lead chose warnings at the template's warning times for idle and lifetime actions and pause expiry, deferring an action until its first warning has been sent, recording sent warnings durably, and a feed entry with no audit entry. Sending only the nearest of several due warnings keeps a restart from flooding a session with stale ones. Keeping banner overrides off keeps an admin's override visible in the timers card, where the page says it is one.
