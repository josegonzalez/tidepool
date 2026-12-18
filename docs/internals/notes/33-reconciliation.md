# #33 Reconciliation and needs attention

## What the PRD said

§7.1.4 said Tidepool lists each provider's resources by installation label "at startup and periodically after", and lists orphan resources and orphan rows on the "Needs attention" page, where an admin adopts or destroys each one; Tidepool never destroys an orphan on its own. §7.34.3 named the four actions: adopt (a row under an owner and template the admin picks) or destroy an orphan resource, and remove or re-link an orphan row. §14.6 drew the list inside the fleet page. Nothing said how often the check runs or how it is turned off, what happens to a row whose instance is in another state, how a check avoids listing a server in the middle of a lifecycle step, what adopting does with the instance's `tidepool.vm` label and any credentials already issued for that id, what removing does to the row, or how destroying runs.

## What was done

The check is a durable job (`reconcile.check`, one at a time, deduplicated) queued at startup, every `reconcile.interval` (a new configuration key: 10 minutes by default, at least 1 minute, `off` for none, read each minute so a reload takes effect) and by an audited "Check now". Each provider that isn't hidden is listed and compared separately: a failed list keeps the provider's items from the check before and shows the error, and a provider without a `list` mode is shown as not checked. Rows updated after the list began, rows still being made or destroyed, and rows with no instance yet are skipped until the next check. The items and each provider's last check are stored in two new tables (`needs_attention`, `reconcile_checks`, migration 0014).

A third kind, the state mismatch, lists a running or stopped row whose instance the provider reports in the other of those states. It has no action; it clears once they agree, and the reconciler never changes the row.

Adopt keeps the label's server id when no row has it, after revoking every join token and agent certificate issued for that id, so an agent from another instance can't take the adopted server over; an adopted running instance waits in `bootstrapping` for its agent to join afresh. Otherwise the row gets a new id. Destroy runs as a durable job (`reconcile.destroy`) that calls `destroy` and then `status` until the instance is gone; an instance labelled for a live server is destroyed by its id alone so the live server's provider state is kept. Remove marks the row `terminated` with an error saying why, without calling the provider, and revokes its agent's certificates. Re-link takes an orphan resource of the same provider. Every action is audited.

The list is served at `/api/admin/needs-attention` and on its own admin page, `/admin/needs-attention`, a sidebar entry after Providers, instead of only inside the fleet page.

Stuck cleanups on the list wait for M7.6.

PRD sections updated: §7.1.4, §7.34.3, §7.25.1 (the `reconcile.interval` key), §10.1 (the two tables), §13.8 (the endpoints), §14.6 and §14.11 (the page and the sidebar).

## Why

The user chose the `reconcile.interval` key and its default, listing state mismatches without an action, and leaving stuck cleanups to M7.6. The user approved the separate page and the adopt behavior, and asked that an adopted row can't be taken over by a stale agent, which is why prior credentials for the kept id are revoked. Destroying as a job keeps a slow or failing provider call out of the request and lets it retry.
