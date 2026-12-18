# #135 add servers UI

## What the PRD said

§7.1.2 described a "New server" form with name, template, region, data size, repo, branch and pause that opens a detail page with a live progress log and a Connect menu. §14.2 and §14.3 drew the home page's server cards (with quota use, timers, Connect and Pause) and the detail page (sessions, previews, storage, progress, timers, details, sharing and the Connect buttons). §14.1 linked a Servers page that nothing drew. §7.24 said server states and progress logs update live over SSE, which §13.11 gives `GET /api/vms/{id}/stream`, not built yet.

## What was done

The servers list (`/vms`), the new-server form (`/vms/new`), the detail page (`/vms/{id}`) and the home page's cards are in the UI. They read and act through `vms.Service` with the API's access rules, which moved into `vmsapi` (`Sees`, `Visible`, `Narrow`, `CanCreate` and `CreatorFor`) so the API and the pages check them one way: owners see and act on their own servers, admins acting as admins on all, a token limited to servers only on those and never creates, and a server the caller can't see answers `404`. Acting from a page takes a browser session, as the account pages do.

The list is a table card in the fleet page's style with a state filter that includes terminated, a Mine and All filter and owner column for admins, and "Load more". The form takes name, template and region; the other options are left out until the API takes them. The detail page has the header with Stop, Start and Terminate as the state allows (Terminate confirmed first, as other destructive actions are), a failed server's error, the progress log and the details; sessions, previews, storage, timers, sharing and the Connect buttons join with their features, and on phones the actions are a two-by-two grid. The progress log shows each event's detail as is, so new kinds show without changes, and marks a provider's errors, retried attempts included, with the cross; once #38's `step` and `status` fields land, whichever of #38 and #135 merges second shows the step and status and marks failed and retrying with the cross. The cards are the user's servers that aren't terminated, newest first, at most 12, with "N servers" in place of quota use until M7.4, and Stop on running cards and Start on stopped ones until Connect and Pause arrive.

Live updates use the activity feed's hub: `/ui/vms/stream` sends an event when a lifecycle entry about a server the caller sees is recorded, and the cards, the list and the detail page reload what they show. State changes are therefore live; a progress line that comes without an activity entry shows at the next state change or reload, until the server stream of §13.11 arrives (#139).

Follow-ups in #144 settle what the PRD left open about focus and refusals. When an action's new state leaves out the pressed button, focus moves to the server's name. A refused action carries the action in the query (`refused=start`, `stop` or `terminate`) and the message is worded from it, not from the current state, so a later reload doesn't say a now-allowed action isn't allowed; a refused card action goes back home with `refused` and `vm`, and the home page says it above the cards. The message stays through live reloads until the next action. The status region announces only the first line of the last progress line, cut to 160 characters. The cards' live reload is refused with `401` when nobody is signed in, as the feed's is, so the cards stay rather than show none.

The browser tests' declared provider now runs `test/ui/provider.sh`, which makes no instances but answers like a provider that does, and the uitest build has `POST /test/vms/{id}/agent`, which stands in for an agent's tunnel opening.

PRD sections updated: §7.1.2, §7.24, §14.2, §14.3 and a new §14.13, and §14.2 and §14.3 again for #144. `docs/internals/ui-layout.md` records the list and form choices.

## Why

The user chose the list's table, its filters and paging, and the cards' Stop and Start (2026-12-18); the lead chose to leave out fields and sections whose features don't exist rather than show them disabled, the progress log's marks, and reloading on the activity hub over a per-server stream for now, with the fully live log filed as #139. Moving the access checks into `vmsapi` keeps a single authorization path for the API and the UI.

The #144 follow-ups came from the re-review of #140: focus that fell to the page, a false empty state when signed out, a long stderr read aloud, and a refusal message that could go stale.
