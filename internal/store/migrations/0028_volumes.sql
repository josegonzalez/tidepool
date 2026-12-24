-- Volumes (PRD §7.9.1-§7.9.4), used by internal/vms.

-- A home volume is a user's, one per provider and region (kind home,
-- vm_name null); a data volume belongs to a server name, one per owner,
-- name, provider and region (kind data). state is creating until the
-- provider's volume-create reports provider_volume_id, then available,
-- or attached while attached_vm_id holds it; attaching, detaching and
-- resizing mark a change the API is making at the provider. An attach
-- sets attached_vm_id to its server as it begins, and a grow sets
-- resize_bytes to the new size, which the storage quota counts, until
-- the provider answers. create_called_at is when volume-create was first
-- called for it, cleared when the provider answers that call with a
-- failure: a volume with it set that never recorded an id is lost when
-- its server goes (the provider may have made it), kept for expiry and
-- offboarding, while one without it is dropped. A volume a
-- create picks is attached to its server in the create's transaction,
-- so two creates can't both take it. error is the last failed change's.
-- monthly_cents is the provider's last monthly estimate for the volume,
-- null for none, and accrued_at when its open cost period began: a
-- volume accrues while it exists, attached or not (§7.21.2).
-- write_lease_vm_id and delete_after are for sync mode (M8.2) and
-- expiry (M8.5).
CREATE TABLE volumes (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  vm_name TEXT,
  provider_id TEXT NOT NULL,
  region TEXT NOT NULL,
  provider_volume_id TEXT,
  size_bytes INTEGER NOT NULL,
  resize_bytes INTEGER,
  state TEXT NOT NULL,
  attached_vm_id TEXT,
  last_detached_at TIMESTAMP,
  error TEXT,
  create_called_at TIMESTAMP,
  monthly_cents REAL,
  accrued_at TIMESTAMP,
  write_lease_vm_id TEXT,
  delete_after TIMESTAMP,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX volumes_home ON volumes (owner_id, provider_id, region) WHERE kind = 'home' AND state != 'lost';
CREATE UNIQUE INDEX volumes_data ON volumes (owner_id, vm_name, provider_id, region) WHERE kind = 'data' AND state != 'lost';
CREATE INDEX volumes_attached ON volumes (attached_vm_id) WHERE attached_vm_id IS NOT NULL;

-- How a server got its home (§7.9.3): '' for none (a provider without
-- volumes, or a template whose home mode isn't block), volume for the
-- owner's home volume, and fresh for an empty home of its own, discarded
-- at terminate, because home_holder_vm_id held the home volume when it
-- was created.
ALTER TABLE vms ADD COLUMN home_mode TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN home_holder_vm_id TEXT;

-- A claimed pool server whose volumes aren't attached yet (§7.5): 1
-- while the claim waits, 2 while the claim job or a start that took it
-- attaches them (given back to 1 on failure, and at startup), 0 once
-- they are attached. Its agent gets no bootstrap run until then, so the
-- run's mounts step names the volumes.
ALTER TABLE vms ADD COLUMN claim_pending INTEGER NOT NULL DEFAULT 0;

-- What a provider answered to its volume modes (§7.9.3), by the
-- provider's name in lowercase: volume-create (supported 0: it has no
-- volumes) and volume-attach (supported 0: it can't attach one to a
-- running server). It outlives a restart; an unsupported answer is
-- asked again a day after learned_at.
CREATE TABLE provider_volume_modes (
  provider TEXT NOT NULL,
  mode TEXT NOT NULL,
  supported INTEGER NOT NULL,
  learned_at TIMESTAMP NOT NULL,
  PRIMARY KEY (provider, mode)
);
