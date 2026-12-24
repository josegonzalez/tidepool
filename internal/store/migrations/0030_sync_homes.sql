-- Sync home mode (PRD §7.9.5), used by internal/vms.

-- A user's sync home, one row per user once a server of theirs used one.
-- lease_vm_id is the server holding the home's write lease, taken with
-- a conditional update when its restore begins, since lease_since;
-- lease_ready is set once that restore succeeded, and only then may the
-- holder write (PUT and DELETE presigns). unpushed is set when the
-- holder stopped without a successful final push: it keeps the lease
-- until a later push succeeds. pending_bytes are the PUT sizes presigned
-- since the last push report, counted with measured_bytes against
-- home.size and the storage quota. measured_bytes and measured_keys are
-- the control server's own listing of the user's prefix after the last
-- push, at measured_at. last_push_at and last_push_vm_id are the last
-- successful push's; last_error is the last failed push's or restore's,
-- at last_error_at. final_since is when the holder's final push at
-- terminate was first tried, for its 15-minute limit.
CREATE TABLE sync_homes (
  user_id TEXT PRIMARY KEY,
  lease_vm_id TEXT,
  lease_since TIMESTAMP,
  lease_ready INTEGER NOT NULL DEFAULT 0,
  unpushed INTEGER NOT NULL DEFAULT 0,
  pending_bytes INTEGER NOT NULL DEFAULT 0,
  measured_bytes INTEGER NOT NULL DEFAULT 0,
  measured_keys INTEGER NOT NULL DEFAULT 0,
  measured_at TIMESTAMP,
  last_push_at TIMESTAMP,
  last_push_vm_id TEXT,
  last_error TEXT,
  last_error_at TIMESTAMP,
  final_since TIMESTAMP,
  updated_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX sync_homes_lease ON sync_homes (lease_vm_id) WHERE lease_vm_id IS NOT NULL;

-- A sync home server's own sync state: its role at its last restore
-- (writer or reader, '' before one), when that restore and its last push
-- succeeded, and its last sync error. sync_attention is the message of a
-- terminate that couldn't push the home in time and put the server back
-- in sync_return_state, the state it was terminated from.
ALTER TABLE vms ADD COLUMN sync_role TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN sync_restored_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN sync_pushed_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN sync_error TEXT;
ALTER TABLE vms ADD COLUMN sync_attention TEXT;
ALTER TABLE vms ADD COLUMN sync_return_state TEXT;

-- A user's own exclude patterns, a JSON array, added to the template's
-- home.excludes for sync pushes and home snapshots.
ALTER TABLE users ADD COLUMN home_excludes TEXT NOT NULL DEFAULT '[]';
