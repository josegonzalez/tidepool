# #437 Every recorded session in a break-glass review

## What the PRD said

§7.35.7 said that a review shows the user's sessions on the hosts while the grant ran, with their recordings. The code listed the first 100 in the order they started, forwards among them, and the number of all.

## What was done

A review lists shells, commands and all else with a recording first, then file transfers without one, then forwards of ports, also remote ones asked for and those the host refused, and of the SSH agent. It still holds 100, with how many of each kind come after them (`sessions_not_shown`) and a cursor (`sessions_next_cursor`) for `GET /api/admin/breakglass-reviews/{id}/sessions`, which pages through all of them.

`access show-review` and `access complete-review` read on until all that is left are forwards, and say how many. `access show-review --all` reads those too.

PRD sections updated: §7.35.7, §13.

## Why

100 forwards, or 100 file transfers, pushed every later shell off the list, though the review is there to find it. Many short commands still fill the first page of the API, but the commands show all of them, and the API says how many shells and commands are missing.

While sessions still run, one can be missed between two pages: a file transfer that turns out not to be one gets a recording and moves to sessions that were read before. The commands therefore read the sessions a second time when some still run, and list what either read found. While the grant or a session still runs, they say that some may be missing.
