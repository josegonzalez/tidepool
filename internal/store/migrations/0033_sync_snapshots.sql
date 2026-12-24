-- Snapshots of sync homes (PRD §7.29, §7.9.5), used by internal/vms.

-- source is what a snapshot is of: 'volume', a block volume through the
-- provider, or 'sync', a sync home copied within object storage under
-- the owner's home-snapshots prefix. A sync snapshot has no volume,
-- provider or region (empty), kind 'home', and source_size_bytes the
-- size of the files it keeps. Once available, it isn't counted on its
-- own: its blobs are in the owner's pool, which sync_homes counts.
ALTER TABLE snapshots ADD COLUMN source TEXT NOT NULL DEFAULT 'volume';
CREATE INDEX snapshots_source ON snapshots (owner_id, source, created_at);
-- note says why Tidepool took a snapshot itself, such as the one a sync
-- home's restore takes first ("before restore of <id>").
ALTER TABLE snapshots ADD COLUMN note TEXT;
-- before_restore marks that snapshot: the home's last few are kept.
ALTER TABLE snapshots ADD COLUMN before_restore INTEGER NOT NULL DEFAULT 0;

-- sync_copy marks a sync home server that restores a writable copy
-- that is never pushed (home.second_server snapshot_copy, as a reader):
-- from sync_copy_snapshot_id, the home's latest snapshot when it took
-- its role, or from the live home when there was none (null).
ALTER TABLE vms ADD COLUMN sync_copy INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vms ADD COLUMN sync_copy_snapshot_id TEXT;

-- snapshot_bytes and snapshot_keys are the control server's listing of
-- the user's home-snapshots prefix (every snapshot's manifest and the
-- shared blob pool, each blob once), counted toward storage; snapshots_at
-- is when the schedule last took (or first saw) a snapshot of the home;
-- restoring_snapshot_id is the snapshot being restored into the home,
-- while no server may take its lease; snapshot_stale marks a listing
-- that failed, which the sync sweep takes again.
ALTER TABLE sync_homes ADD COLUMN snapshot_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sync_homes ADD COLUMN snapshot_keys INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sync_homes ADD COLUMN snapshot_stale INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sync_homes ADD COLUMN snapshots_at TIMESTAMP;
ALTER TABLE sync_homes ADD COLUMN restoring_snapshot_id TEXT;
