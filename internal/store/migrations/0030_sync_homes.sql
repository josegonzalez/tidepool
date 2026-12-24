-- Sync home mode (PRD §7.9.5), used by internal/vms.

-- A user's sync home, one row per user once a server of theirs used one.
-- lease_vm_id is the server holding the home's write lease, taken with
-- a conditional update when its restore begins, since lease_since;
-- lease_ready is set once that restore succeeded, and only then may the
-- holder write (PUT and DELETE presigns). unpushed is set when the
-- holder stopped without a successful final push: it keeps the lease
-- until a later push succeeds. measured_bytes and measured_keys are the
-- control server's own listing of the user's prefix after a push, at
-- measured_at (measured_keys is set to the most it counts when the
-- listing passed it); written_at is when write URLs were last presigned,
-- so a push report measures only when something may have changed.
-- pending_bytes and pending_keys are the running totals of the home's
-- sync_presigns rows (keys without the manifest), kept as rows change.
-- last_push_at and last_push_vm_id are the last
-- successful push's; last_error is the last failed push's or restore's,
-- at last_error_at. final_since is when the holder's final push at
-- terminate was first tried, for its 15-minute limit.
CREATE TABLE sync_homes (
  user_id TEXT PRIMARY KEY,
  lease_vm_id TEXT,
  lease_since TIMESTAMP,
  lease_ready INTEGER NOT NULL DEFAULT 0,
  unpushed INTEGER NOT NULL DEFAULT 0,
  measured_bytes INTEGER NOT NULL DEFAULT 0,
  measured_keys INTEGER NOT NULL DEFAULT 0,
  measured_at TIMESTAMP,
  written_at TIMESTAMP,
  pending_bytes INTEGER NOT NULL DEFAULT 0,
  pending_keys INTEGER NOT NULL DEFAULT 0,
  last_push_at TIMESTAMP,
  last_push_vm_id TEXT,
  last_error TEXT,
  last_error_at TIMESTAMP,
  final_since TIMESTAMP,
  updated_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX sync_homes_lease ON sync_homes (lease_vm_id) WHERE lease_vm_id IS NOT NULL;

-- The PUT URLs presigned on a user's sync home, one row per key with the
-- largest length signed for it, when it was last presigned and when its
-- last URL expires. Rows count with measured_bytes and measured_keys
-- against the home's limits, whoever holds the lease, until a
-- measurement that began after they were presigned finds their key or
-- began after they expired; a row that expired unmeasured keeps counting
-- and holds off new writes until the home is measured.
CREATE TABLE sync_presigns (
  user_id TEXT NOT NULL,
  key TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  presigned_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  PRIMARY KEY (user_id, key)
);
CREATE INDEX sync_presigns_user ON sync_presigns (user_id, expires_at);
CREATE INDEX sync_presigns_expiry ON sync_presigns (expires_at);

-- A sync home server's own sync state: its role at its last restore
-- (writer or reader, '' before one), when that restore and its last push
-- succeeded, and its last sync error. sync_attention is the message of a
-- terminate that couldn't push the home in time and put the server back
-- in sync_return_state, the state it was terminated from, or of a
-- holder kept with changes it couldn't push. sync_system is set while a
-- system terminate (idle, lifetime or quota) waits on the final push: a
-- push that keeps failing stops the server instead. sync_held_at and
-- sync_held_reason are when a system terminate of a stopped holder with
-- unpushed changes was first skipped, and its reason, listed on the needs
-- attention page. sync_final_at is when its last final push succeeded.
ALTER TABLE vms ADD COLUMN sync_role TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN sync_restored_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN sync_pushed_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN sync_error TEXT;
ALTER TABLE vms ADD COLUMN sync_attention TEXT;
ALTER TABLE vms ADD COLUMN sync_return_state TEXT;
ALTER TABLE vms ADD COLUMN sync_system INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vms ADD COLUMN sync_held_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN sync_held_reason TEXT;
ALTER TABLE vms ADD COLUMN sync_final_at TIMESTAMP;

-- A user's own exclude patterns, a JSON array, added to the template's
-- home.excludes for sync pushes and home snapshots.
ALTER TABLE users ADD COLUMN home_excludes TEXT NOT NULL DEFAULT '[]';
