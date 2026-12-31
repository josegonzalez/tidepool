# #483 Don't destroy after a failed module fetch

## What the PRD said

A call of one of the ten optional modes that failed before a `module.source` module's `tidepool.json` could be read was answered as unsupported, and didn't count against the provider's health (§7.3.2).

## What was done

Such a call is a failure like any other: the usual rules for the provider's health apply, and it is tried again where the job is. "Unsupported" is answered only once `tidepool.json` was read. The failure is marked, so that it teaches nothing about the mode, and so that a call that timed out or was cancelled then leaves no `lost` volume or snapshot.

Older gaps next to these are closed. A volume whose first `volume-create` was refused, as the provider was degraded, is no longer kept as `lost`. A snapshot whose third attempt was cut short by a killed server no longer stays `creating`: its job retries forever in the queue, as a restore's does, and gives up by itself after three attempts. A snapshot whose volume couldn't be looked up, as the server was stopping or the database failed, is tried again instead of dropped, and so is a restore whose snapshot couldn't be.

A snapshot or a restore used to be judged by its last attempt alone, so a failed fetch after an attempt that may have worked dropped it, and nobody knew of what the provider had made. Now it is kept as `lost` when any attempt may have made it. An OpenTofu module that was applied, but whose outputs couldn't be read, counts as one that may have, for every mode. A server's volume that an earlier attempt may have made is also kept as `lost` when the provider then answers that it has no volumes. A `snapshot_copy` home that was made before that answer is deleted: it became an ordinary unattached volume, which nothing deleted.

§7.3.2, §7.4.5, §7.9.3, §7.29 and §7.34.2 say so. §7.34.2 now also says that any job that is retried without a limit can show up as stuck, snapshots and restores included.

Limits:

- An "unsupported" learned wrongly before an upgrade counts until it is 24 hours old. New servers on that provider have no volumes until then.
- A volume or snapshot that was marked as one the provider can't delete stays so until it is deleted again.
- A create on a module without volumes, whose fetch for `volume-create` fails, needs another attempt. Before, it went on without volumes at once.
- The probe of a degraded provider is `list`, which fetches nothing for a module. A provider whose module can't be fetched is healthy again at the next `list` that works, and can degrade again.
- A snapshot job from before the upgrade still ends in the queue after its third attempt.
- A snapshot being taken during the upgrade can end as `lost` though nothing was taken, since an earlier version marked it before a failure too.
- A call cancelled while it waited for another call on the same volume can still leave a `lost` volume.

## Why

Taking a failed fetch for "unsupported" destroyed an instance with its volumes attached, and made servers without their home volume. A create or a destroy needs the same fetch, so while the source can't be reached they couldn't have worked either.
