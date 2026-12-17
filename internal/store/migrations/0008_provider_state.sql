-- Provider state (PRD §7.3.1, §7.33.1), used by internal/providers.

-- A row is one resource's state: a script provider's state blob (kind
-- script), handed back to the script on every later call for the
-- resource, or, with M4.3, a server's OpenTofu state (kind tofu) and its
-- lock. resource_key names the provider by its id and the resource, such
-- as "config:docker/vm:<id>", so a provider made again with a deleted
-- one's name starts with no state. state is opaque to Tidepool.
CREATE TABLE provider_state (
  resource_key TEXT NOT NULL,
  kind TEXT NOT NULL,                 -- script | tofu
  state BLOB,
  lock_id TEXT,
  lock_info TEXT,
  updated_at TIMESTAMP NOT NULL,
  PRIMARY KEY (resource_key, kind)
);

-- Providers managed through the API and the admin pages (PRD §7.3,
-- §7.25.1). A provider the configuration file declares isn't stored; one
-- it declares with the same name, without regard to case, hides a row
-- here. script_path is a plain file name in <data_dir>/providers, which
-- the operator fills; it is checked again on every call. timeout is in
-- nanoseconds, 0 for the default. env is the script's environment
-- variables, a JSON object sealed with AES-256-GCM under the key in
-- <data_dir>/keys/provider-env.key with the provider's id as associated
-- data, so a database backup alone doesn't reveal them.
CREATE TABLE providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL COLLATE NOCASE UNIQUE,
  type TEXT NOT NULL,                 -- script
  script_path TEXT NOT NULL,
  timeout INTEGER NOT NULL DEFAULT 0,
  env TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);
