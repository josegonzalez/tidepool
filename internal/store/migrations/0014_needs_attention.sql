-- Reconciliation and the needs attention list (PRD §7.1.4, §7.34.3),
-- used by internal/reconcile.

-- A row is drift reconciliation found between a provider's instances
-- and the vms table: an instance with the installation's label that no
-- server records (orphan_resource), a server whose instance the
-- provider no longer lists (orphan_row), or a server whose state
-- disagrees with its instance's (state_mismatch). Each check replaces
-- the provider's rows, keeping first_seen_at for drift seen again.
-- instance_id is the provider's, empty for an orphan row or for a list
-- entry whose create never reported one; vm_id is the server the
-- instance's tidepool.vm label names, or the orphan row's server.
-- labels is the instance's labels as a JSON object. job_id is the
-- destroy job an admin started for an orphan resource.
CREATE TABLE needs_attention (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                 -- orphan_resource | orphan_row | state_mismatch
  provider_id TEXT NOT NULL,
  instance_id TEXT NOT NULL DEFAULT '',
  vm_id TEXT NOT NULL DEFAULT '',
  instance_state TEXT NOT NULL DEFAULT '',
  labels TEXT NOT NULL DEFAULT '{}',
  job_id TEXT,
  first_seen_at TIMESTAMP NOT NULL,
  last_seen_at TIMESTAMP NOT NULL
);
CREATE UNIQUE INDEX needs_attention_key ON needs_attention (kind, provider_id, instance_id, vm_id);

-- The last check of each provider: when it ran, and why it couldn't
-- list (error) or that it can't (unsupported).
CREATE TABLE reconcile_checks (
  provider_id TEXT PRIMARY KEY,
  checked_at TIMESTAMP NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  unsupported INTEGER NOT NULL DEFAULT 0
);
