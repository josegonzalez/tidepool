# #219 Count and stop expiring undeletable volumes

## What the PRD said

§7.29 said a provider that can't delete leaves the volume with an error, and one whose home or server name a new volume took meanwhile is left `lost`. §7.21.1 counted every volume toward storage except `lost` ones, and the expiry sweep gave every unattached data volume without an expiry one, so a volume the provider refused to delete was warned of and sent to `volume-delete` again about every 30 days.

## What was done

A volume whose delete the provider answered unsupported counts toward storage at its size even when it is `lost`, loses its expiry, and is left out of the expiry sweep, until a server takes it and clears its error. §7.21.1 and §7.29 are updated.

## Why

Such a volume still exists at the provider, so repeating "delete X, create a server named X" would pile up provider volumes the quota didn't see, and telling its owner it is deleted in 7 days, then calling `volume-delete` again, can never succeed. This follows the #216 reviews; it only happens on a third-party provider that answers `volume-delete` unsupported.
