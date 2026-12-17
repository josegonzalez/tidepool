-- API tokens, groups and permission sets (PRD §7.26.3 to §7.26.5), used
-- by internal/auth.

-- The last request a user made signed in through the auth proxy: a proxy
-- user's API tokens stop working when it is too old.
ALTER TABLE users ADD COLUMN last_proxy_sign_in_at TIMESTAMP;

-- A token is stored only as the SHA-256 of its value; prefix is the part
-- shown to tell tokens apart. servers is a JSON array of server ids the
-- token is limited to, or null for none.
CREATE TABLE api_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  prefix TEXT NOT NULL,
  scope TEXT NOT NULL,                -- read | vm_control | admin
  servers TEXT,
  created_by TEXT NOT NULL REFERENCES users(id),  -- the owner, or the admin who made it for them
  created_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  last_used_at TIMESTAMP
);
CREATE INDEX api_tokens_user ON api_tokens (user_id, created_at);
CREATE INDEX api_tokens_expires ON api_tokens (expires_at);

-- permissions is a JSON document (internal/permissions.Permissions).
CREATE TABLE permission_sets (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE NOT NULL COLLATE NOCASE,
  description TEXT,
  permissions TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL
);

-- proxy_group links the group to a name in the auth proxy's groups
-- header.
CREATE TABLE groups (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE NOT NULL COLLATE NOCASE,
  description TEXT,
  proxy_group TEXT UNIQUE,
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE group_members (
  group_id TEXT NOT NULL REFERENCES groups(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  source TEXT NOT NULL,               -- local | proxy
  added_at TIMESTAMP NOT NULL,
  PRIMARY KEY (group_id, user_id)
);
CREATE INDEX group_members_user ON group_members (user_id);

-- permission_set_id is a permission_sets id, or "config:<name>" for a
-- set declared in the configuration file, so it has no foreign key.
CREATE TABLE subject_permission_sets (
  subject_kind TEXT NOT NULL,         -- user | group
  subject_id TEXT NOT NULL,
  permission_set_id TEXT NOT NULL,
  PRIMARY KEY (subject_kind, subject_id, permission_set_id)
);
CREATE INDEX subject_permission_sets_set ON subject_permission_sets (permission_set_id);

-- The example sets of PRD §7.17.1, editable and assigned to no one.
INSERT INTO permission_sets (id, name, description, permissions, created_at, updated_at) VALUES
  ('ps-viewer', 'viewer', 'Watch sessions on a shared server.', '{"server":["view_sessions","join_read"]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('ps-user', 'user', 'Connect to a shared server.', '{"server":["connect"]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
  ('ps-co-owner', 'co-owner', 'Connect, pause, stop, share and manage previews on a shared server.', '{"server":["connect","pause","stop","share","previews"]}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
