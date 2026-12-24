-- Users' home credentials (PRD §7.9.6.1), used by internal/homecreds.

-- One row per user and credential name a template's home_network names,
-- such as keytab. value is the credential's bytes sealed with
-- AES-256-GCM under the provider environment key, with the user's id and
-- the name as associated data; it is never read back to anyone but the
-- agent of a server the user owns. set_at is when it was last set, and
-- set_by the admin who set it.
CREATE TABLE home_credentials (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  set_at TIMESTAMP NOT NULL,
  set_by TEXT,
  PRIMARY KEY (user_id, name)
);
