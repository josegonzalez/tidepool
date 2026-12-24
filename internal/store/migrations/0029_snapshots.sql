-- Snapshots, cloning and volume expiry (PRD §7.29), used by internal/vms.

-- A snapshot of a home or data volume. It belongs to the volume's owner
-- and keeps what it was taken of (kind, vm_name, provider, region and
-- source_size_bytes, the volume's size then), so it outlives the volume.
-- state is creating until the provider's snapshot-create reports
-- provider_snapshot_id, then available; deleting while its delete job
-- runs; lost when snapshot-create was called but its answer never came
-- (the provider may have made it), kept until deleted and not counted.
-- size_bytes is what the storage quota counts: the size the provider
-- reported (size_reported 1), else source_size_bytes. scheduled marks a
-- snapshot the template's schedule took, which snapshots.keep prunes;
-- created_by is the user who took one on demand, null for the schedule.
-- create_called_at is when snapshot-create was first called for it.
CREATE TABLE snapshots (
  id TEXT PRIMARY KEY,
  volume_id TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  vm_name TEXT,
  provider_id TEXT NOT NULL,
  region TEXT NOT NULL,
  provider_snapshot_id TEXT,
  source_size_bytes INTEGER NOT NULL,
  size_bytes INTEGER NOT NULL,
  size_reported INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL,
  scheduled INTEGER NOT NULL,
  created_by TEXT,
  error TEXT,
  create_called_at TIMESTAMP,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE INDEX snapshots_volume ON snapshots (volume_id, created_at);
CREATE INDEX snapshots_owner ON snapshots (owner_id, created_at);

-- source_snapshot_id is the snapshot a volume is made from
-- (volume-from-snapshot) instead of empty: a restore, a clone, a
-- template's data seed or a snapshot_copy home. scratch marks a
-- snapshot_copy home, a server's own copy deleted at its terminate.
-- delete_after (0028) is when an unattached data volume expires, set
-- when it is detached; expiry_warned is the lead, in seconds, of the
-- latest expiry warning sent for it, and expiry_warned_at when, both
-- cleared when delete_after changes. last_scheduled_at is when the
-- schedule last took (or first saw) a snapshot of the volume.
ALTER TABLE volumes ADD COLUMN source_snapshot_id TEXT;
ALTER TABLE volumes ADD COLUMN scratch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE volumes ADD COLUMN expiry_warned INTEGER;
ALTER TABLE volumes ADD COLUMN expiry_warned_at TIMESTAMP;
ALTER TABLE volumes ADD COLUMN last_scheduled_at TIMESTAMP;

-- A volume being deleted, and a scratch copy, no longer hold the
-- owner's home or the server name's data volume: a create meanwhile
-- makes a new one.
DROP INDEX volumes_home;
DROP INDEX volumes_data;
CREATE UNIQUE INDEX volumes_home ON volumes (owner_id, provider_id, region)
  WHERE kind = 'home' AND state NOT IN ('lost', 'deleting') AND scratch = 0;
CREATE UNIQUE INDEX volumes_data ON volumes (owner_id, vm_name, provider_id, region)
  WHERE kind = 'data' AND state NOT IN ('lost', 'deleting') AND scratch = 0;
