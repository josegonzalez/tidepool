-- Servers and their lifecycle events (PRD §7.1, §7.4, §10.1), used by
-- internal/vms.

-- A row is a server Tidepool made, kept after it is terminated for the
-- record. A name is unique among its owner's servers that aren't
-- terminated; SQLite treats NULLs as distinct, so a partial index does
-- this rather than a UNIQUE (owner_id, name, terminated_at). provider_id
-- is the provider's id (config:<name> for a declared one), which keys
-- its state. instance_id and addresses (a JSON object of public and
-- private lists) are the provider's. error is the last failure, safe to
-- show. seq numbers the servers in the order they were made, for the
-- list's pages: unlike the rowid, nothing renumbers it.
CREATE TABLE vms (
  id TEXT PRIMARY KEY,
  seq INTEGER NOT NULL UNIQUE,
  owner_id TEXT NOT NULL,
  name TEXT NOT NULL,
  template_id TEXT NOT NULL,
  template_version INTEGER NOT NULL,
  provider_id TEXT NOT NULL,
  region TEXT NOT NULL,
  arch TEXT NOT NULL,
  state TEXT NOT NULL,                -- pending | provisioning | bootstrapping | running | stopping | stopped | terminating | terminated | failed
  instance_id TEXT,
  addresses TEXT,
  pool_state TEXT,                    -- null | ready | claimed
  is_job INTEGER NOT NULL DEFAULT 0,
  running_since TIMESTAMP,
  last_activity_at TIMESTAMP,
  agent_last_seen_at TIMESTAMP,
  error TEXT,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  terminated_at TIMESTAMP
);
CREATE UNIQUE INDEX vms_owner_name ON vms (owner_id, name) WHERE terminated_at IS NULL;
CREATE INDEX vms_template ON vms (template_id);
CREATE INDEX vms_state ON vms (state);

-- The installation's id, one row made on first start, which labels
-- every provider resource so reconciliation can find this
-- installation's (§7.1.4).
CREATE TABLE installation (
  id TEXT PRIMARY KEY,
  created_at TIMESTAMP NOT NULL
);

-- A server's progress log and lifecycle events, oldest first by id.
CREATE TABLE vm_events (
  id INTEGER PRIMARY KEY,
  vm_id TEXT NOT NULL,
  at TIMESTAMP NOT NULL,
  kind TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX vm_events_vm ON vm_events (vm_id, id);
