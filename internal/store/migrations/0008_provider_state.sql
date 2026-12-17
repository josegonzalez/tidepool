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

-- Providers managed through the API and the admin pages (PRD §7.3,
-- §7.25.1). A provider the configuration file declares isn't stored; one
-- it declares with the same name, without regard to case, hides a row
-- here. script_path is a plain file name in <data_dir>/providers, which
-- the operator fills; it is checked again on every call. timeout is in
-- nanoseconds, 0 for the default. env is a JSON object of the script's
-- environment variables, whose values are secret; pass_env a JSON array
-- of names of the control server's own variables.
CREATE TABLE providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL COLLATE NOCASE UNIQUE,
  type TEXT NOT NULL,                 -- script
  script_path TEXT NOT NULL,
  timeout INTEGER NOT NULL DEFAULT 0,
  env TEXT NOT NULL DEFAULT '{}',
  pass_env TEXT NOT NULL DEFAULT '[]',
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
