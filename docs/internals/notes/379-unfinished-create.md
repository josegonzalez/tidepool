# #379 Run a create again that made no instance

## What the PRD said

A retried create adopts the instance the provider's `list` finds with the server's labels (§7.4). OpenTofu lists a server whose create never reported an instance as `pending` with an empty id (§7.3.2). It didn't say what a retry makes of that.

## What was done

A retry adopts only an instance with an id that the provider doesn't report as gone. Otherwise it runs `create` again, which with OpenTofu finishes what the failed one began. An instance that `list` shows as live and `status` calls gone may only be one that a provider's lookup lags on, so the retry looks again 30 seconds later first, without counting the attempt. It creates once `list` no longer shows it, or `status` says the same again.

A terminate and the cleanup of a failed server still destroy the entry without an id, since the failed create may have left something behind. The progress log calls it what an unfinished create left.

§7.4 is updated.

## Why

The retry took the entry for an instance, so the server waited in `bootstrapping` for an agent that didn't exist until its deadline failed it.
