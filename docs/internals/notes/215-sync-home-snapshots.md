# #215 Snapshots of sync homes

## What the PRD said

§7.29 said snapshots were of block volumes, and that snapshots of `sync` homes, with the sync excludes (§7.9.5), were a follow-up with a seam in the code. §7.9.3 said `snapshot_copy` needs `block` home mode and template validation refused it with `sync`. §7.9.5 said excludes apply to sync pushes and to snapshots, without saying whose excludes a snapshot uses. §7.21.1 counted the sync home at its measured size and snapshots at the provider's size. It didn't say where sync snapshots are stored, how a sync home is restored from one, or how they are kept apart between users.

## What was done

A sync home's snapshots are stored by the control server, with its own keys, in a pool per user under `<prefix>/home-snapshots/<user id>/`: a `blobs/<sha256>` object per distinct file content shared by all of the user's snapshots, and a `manifests/<snapshot id>.json` per snapshot. Taking one reads the home's manifest, leaves out the excluded entries, copies only the blobs the pool lacks with server-side copies, then writes the snapshot's manifest. Deleting one deletes the manifests of snapshots that are gone or being deleted, then the blobs no remaining manifest names, and deletes nothing when a manifest can't be read. Snapshot rows gain `source` (`volume` or `sync`) and `note`, and `sync_homes` the pool's measured size, the schedule's mark and the restore in progress (migration 0033). The API gains `POST /api/me/home/snapshots`, `POST /api/users/{id}/home/snapshots` and `POST /api/snapshots/{id}/restore-home`, the CLI `tidepool home snapshot` and `snapshots restore --sync-home`, and the UI a Snapshot button on the sync home card, the volumes page and the Account page, and a Restore button for sync snapshots on the volumes page.

The storage quota counts the pool's measured size, as each file is stored once, plus a snapshot being taken at the home's measured size until it is copied. Scheduled snapshots of a sync home are taken once a run per home from the schedule of a template of one of the owner's servers, keeping that template's `snapshots.keep` (default 7); on-demand ones are kept until deleted.

A restore replaces the home in place, after an on-demand snapshot of the home as it is, noted "before restore of <id>", so it can be undone; the quota is checked for both. It is refused while a live server holds the write lease, while a sync home server of the owner is starting, and while the home is being restored, and creates and starts of the owner's sync home servers wait until it is done. It is audited as `snapshot.restore` with the first snapshot's id. A snapshot that can't be taken first fails the restore and leaves the home unchanged.

`snapshot_copy` is allowed with `sync` homes: a reader under it restores the home's latest available snapshot as a writable copy that is never pushed and is discarded at terminate, and with no snapshot yet it restores the live home read-only, as any reader, with the reason in the progress log and on the server page. The control server does this by presigning the reader's reads on the snapshot instead of the home, so the agent is unchanged.

Scheduled snapshots use the scheduling template's `home.excludes` and the user's; on-demand ones, and the one before a restore, use those of the template of the server that last pushed the home and the user's, or the user's alone when that server is gone.

§7.9.3, §7.9.5, §7.21.1, §7.29, §10 (schema) and §13.3 are updated.

## Why

The lead approved the per-user pool, the collection, the storage counting and the key layout, which keeps each user's snapshots under their own prefix that no agent is ever presigned for, except a `snapshot_copy` reader's reads of its own owner's pool, so one user can never read another's snapshots. The user chose replacing the home in place with an automatic snapshot first so a restore can be undone, supporting `snapshot_copy` for sync homes with the same fallback as #60, and the excludes rule. The user's #60 decisions on `snapshots.keep` and keeping on-demand snapshots apply unchanged. Deleting a user's sync snapshots when they are offboarded stays with #61.
