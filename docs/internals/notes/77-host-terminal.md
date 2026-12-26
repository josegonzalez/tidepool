# #77 Web terminal on registered hosts

## What the PRD said

§7.35.9 said that the web terminal applies to registered hosts, and §7.14 described it for servers only. Neither said which login it uses, how an admin names one, or what an address that opens a shell does when another site links to it.

## What was done

`/hosts/{id}/terminal` is the page and `GET /api/hosts/{id}/terminal?login=` its WebSocket, with the code of the server terminal's. `gateway.OpenWeb` asks the gateway for `<login>+<id>`, so routing, the hop, recording, limits and closing are those of an SSH connection. Such an address could name something else once the host is gone, as one of the user's servers or one to create, so a connection that came for a host is refused unless its route is to exactly that host (`onlyHost`).

The page connects by itself only with `Sec-Fetch-Site: same-origin` and a `Referer` of the list of hosts, the host's page or its choice of a login. `same-site` isn't enough, as previews run other people's code on subdomains, nor is `none`, which a link in a mail app has too. Browsers send the header only over HTTPS or to localhost, so over plain HTTP there is always a click. The origin alone isn't enough: someone who follows such a link signed out arrives from the sign-in page, and whatever runs in a terminal can write a link there. The terminal also doesn't open links to Tidepool itself, on servers as well.

A terminal's WebSocket opens before the machine is reached. The server now reads it meanwhile, so that a closed tab stops the attempt, and hands on what was typed once the session is open, on servers as well.

A connection to a host that closes tells its sessions why. The in-memory connection of a web terminal closed at once after that, which could lose the message, so it now ends its side and lets the other read to the end, as a socket does.

Several tabs opened at once each have the host's agent check the user's own account, one after another, as several SSH connections do. The first makes it, and the others find it.

A change to the user's permission sets or groups ends their web terminals like their other streams, on servers too, and then the page only says Disconnected. What the profile, a grant or the host decides is told in the terminal first.

§7.14, §7.35.9, §13.6 and §13.13 are updated.

## Why

The user decided that the terminal comes before the hosts' pages, and that a visit from another site takes a click. A preview's subdomain counts as another site since its content is not Tidepool's. The PRD names no second factor for sudo or break-glass, so a web session gets what an SSH key gets, as it does on servers.
