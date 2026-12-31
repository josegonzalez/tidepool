# #440 Terminate when a provider can't stop or detach

## What the PRD said

A terminate stops an instance that has volumes, unless the provider answered `volume-detach` as unsupported in the last 24 hours (§7.4.5). A provider that can't detach, and whose `stop` kept failing before it had said so, was never asked for a detach, so the terminate never ended.

## What was done

A script can answer `modes` with the modes it supports. Each attempt of a terminate, or of the cleanup of a failed server, asks before it stops the instance, and doesn't stop it when `volume-detach` isn't listed. Tidepool answers for an OpenTofu module from its `tidepool.json`. The answer isn't kept, has to come within a minute, and doesn't count for the provider's health. Without a usable list a terminate does what it did before.

A provider that last answered a detach with anything but unsupported has its instances stopped whatever it lists. An owner's own detach that worked now counts for this too. A detach that was cut short, or for which the provider couldn't be started, no longer does.

An empty list, or one with an unknown name, isn't used. That includes `discover` until Tidepool has that mode.

§7.3.1, §7.3.2, §7.3.4, §7.3.5 and §7.4.5 say so.

Limits:

- A script without `modes` can still get stuck as before. An operator who copied the Docker example has to copy it again.
- A later "unsupported" replaces an earlier detach that worked, as before.
- A provider that is changed between the list and the detach can detach from a running machine, which the progress log then says.
- The minute counts against the attempt's 25 minutes, and a long `opentofu.cancel_grace` adds to it when the fetch of a module is stopped.
- An earlier detach that failed counts as support until a stop works and the provider is asked again, so a stop that keeps failing can still hold up a terminate then.

## Why

The user chose that scripts say what they support, over guessing from failures, and that a provider that has detached before is stopped first. A stop protects the last writes, so when in doubt the instance is stopped.
