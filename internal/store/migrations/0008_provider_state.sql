-- Provider state (PRD §7.3.1, §7.33.1), used by internal/providers.

-- A row is one resource's state: a script provider's state blob (kind
-- script), handed back to the script on every later call for the
-- resource, or, with M4.3, a server's OpenTofu state (kind tofu) and its
-- lock. resource_key names the provider and the resource, such as
-- "docker/vm:<id>". state is opaque to Tidepool.
CREATE TABLE provider_state (
  resource_key TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                 -- script | tofu
  state BLOB,
  lock_id TEXT,
  lock_info TEXT,
  updated_at TIMESTAMP NOT NULL
);
