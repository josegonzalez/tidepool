# #270 add tidepool login

## What the PRD said

§7.23 said the CLI authenticates with an API token that `tidepool login` creates through a browser sign-in, and listed `login` among the server commands. Nothing said how the browser and the CLI reach each other, where the token is kept, or how to sign out. §7.26.3 said tokens are created in a browser session and that their expiry has no default.

## What was done

`tidepool login` signs in, and `tidepool logout` revokes the saved token and forgets it. By default the browser returns to a listener on `127.0.0.1`; `--device` uses a code typed in any browser instead, and is chosen by itself over SSH, on Linux without a display and when there is no browser to open. Both use PKCE. The approval page preselects 30 days, and the Account page's tokens still have no default. The admin scope is never preselected, and a device code can't ask for it. The other commands use the saved token and the last server signed in to when none is named. §7.23, §7.26.3, §7.27, §13.1, §13.7 and §14.10 are updated.

Requests that wait for approval are kept in memory, so there is no migration, and a server restart ends them. Approvals (`cli_login.approve`), denials (`cli_login.deny`), wrong device codes (`cli_login.guess`) and the token (`token.create`) are audited. Starting a request and asking for its token aren't, since anyone can do both without signing in.

The page is opened through a temporary file, not as the browser's argument, and shows a check code the terminal shows too. A browser that can't open the file, as some snap and flatpak ones can't, leaves the printed link. A temporary password's page now goes on to the page the user asked for, for every page and not only the CLI's.

Behind an auth proxy that signs every request in, the proxy must let `/api/cli-login` through without a sign-in, as it must for the CLI's other API requests.

## Why

The user chose the names `login` and `logout`, and the 30 days for tokens made by `tidepool login` only. The CLI's command check (`commandtest.ValidateCommands`) reports those names as easy to confuse, so its similar names check, and no other, is skipped for these two commands, which cli-skeleton v0.27.2 allows.

A device code can be phished: someone starts a request and talks the victim into typing its code. So the code never comes from a link, the page warns about it and shows where the request came from, and the admin scope isn't available that way. The token is made only when the CLI collects it, so its value is never stored on the server and an abandoned approval leaves no token behind.

A loopback link can be phished too, by someone who listens on the victim's `127.0.0.1`, such as through a forwarded port, which is what the check code is for. Another user of the machine could read the link from the browser's arguments and approve it as themselves, so the victim's CLI would act in their account; the temporary file keeps the link from them, and the CLI asks before one user's token replaces another's.

A token from a file goes only to a server the user names, since the saved server may be another one, whose operator would get the token. When the table of requests is full, the network that holds the most loses its oldest instead of everyone being refused, so nobody can block signing in for the rest without an account. Behind a proxy the server doesn't trust, the clients can't be told apart, so one that keeps asking can still push out the others' requests: `auth.proxy.trusted_proxies` prevents it. Approved requests are never dropped, so a user can have only 10 of them uncollected.

Anyone can send `X-Forwarded-For`, with or without a proxy. So the page always shows the address that connected and compares it with the browser's, and the header only adds that the address may be a proxy's. Hiding the address instead would let whoever sent the link hide where they are.
