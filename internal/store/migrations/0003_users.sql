-- Users, invites, SSH keys and web sessions (PRD §7.26.1, §7.26.2), used
-- by internal/auth. Users are never deleted, so their UIDs and GIDs are
-- never reused (§7.9.2).
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL COLLATE NOCASE,
  role TEXT NOT NULL,                 -- developer | admin
  source TEXT NOT NULL,               -- builtin | proxy
  display_name TEXT,
  email TEXT,
  password_hash TEXT,                 -- argon2id; null for proxy users
  must_change_password INTEGER NOT NULL DEFAULT 0,
  uid INTEGER UNIQUE NOT NULL,
  gid INTEGER UNIQUE NOT NULL,
  shell TEXT,
  dotfiles_repo TEXT,
  setup_script TEXT,
  default_template_id TEXT,
  default_region TEXT,
  disabled_at TIMESTAMP,
  volumes_delete_after TIMESTAMP,
  last_seen_at TIMESTAMP,
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE invites (
  id TEXT PRIMARY KEY,
  token_hash TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  used_at TIMESTAMP,
  used_by TEXT REFERENCES users(id),
  revoked_at TIMESTAMP
);

CREATE TABLE ssh_keys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  public_key TEXT NOT NULL,           -- type and base64 key, without a comment
  fingerprint TEXT UNIQUE NOT NULL,   -- SHA256:...
  name TEXT,
  created_at TIMESTAMP NOT NULL
);
CREATE INDEX ssh_keys_user ON ssh_keys (user_id, created_at);

-- Server-side sessions, as Logpond: the cookie carries the session id,
-- which is stored only as its SHA-256.
CREATE TABLE web_sessions (
  id_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  created_at TIMESTAMP NOT NULL,
  last_seen_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,          -- slides with use, up to absolute_expires_at
  absolute_expires_at TIMESTAMP NOT NULL
);
CREATE INDEX web_sessions_user ON web_sessions (user_id, created_at);
CREATE INDEX web_sessions_expires ON web_sessions (expires_at);

-- Generated secrets, such as the session signing key when
-- auth.session.secret is empty.
CREATE TABLE auth_secrets (
  name TEXT PRIMARY KEY,
  value BLOB NOT NULL
);
