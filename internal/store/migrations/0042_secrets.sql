-- Secrets (PRD §7.19), used by internal/secretstores. Tidepool keeps
-- where secrets are and how they map onto a server, never their values.

-- The secret stores managed in the admin pages and the API; those the
-- configuration file declares aren't stored and hide a row of the same
-- name. config is the store's other settings as JSON (audience,
-- address, role, region, mount, namespace, tenant and user_refs): where
-- the backend is and how identity tokens log in to it, no credential.
CREATE TABLE secret_stores (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL COLLATE NOCASE UNIQUE,
  type TEXT NOT NULL,                 -- vault | aws | gcp | azure
  config TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);

-- Users' own secret refs, which apply to every server they own. A
-- template's refs live in its versions' specs (secret_refs). store is
-- the store's name, remote_path the secret's path in it and key the
-- field of it to take. target_kind says where the value goes on the
-- server: env (target is the variable), file (target is the path in the
-- home, with mode) or none, for a ref only a home file names.
CREATE TABLE secret_refs (
  id TEXT PRIMARY KEY,
  owner_kind TEXT NOT NULL,           -- user
  owner_id TEXT NOT NULL,
  name TEXT NOT NULL,
  store TEXT NOT NULL,
  remote_path TEXT NOT NULL,
  key TEXT NOT NULL DEFAULT '',
  target_kind TEXT NOT NULL,          -- env | file | none
  target TEXT NOT NULL DEFAULT '',
  mode TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  UNIQUE (owner_kind, owner_id, name)
);
