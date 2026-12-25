-- Server sharing (PRD §7.17.1), used by internal/auth: a server's owner
-- grants a permission set on it to a user or a group. A subject has one
-- grant on a server, and a server at most 50. A terminated server's
-- grants give nothing and are deleted within a minute, a
-- deleted group's and a deleted permission set's with them.
CREATE TABLE vm_grants (
  vm_id TEXT NOT NULL,
  subject_kind TEXT NOT NULL,         -- user | group
  subject_id TEXT NOT NULL,
  permission_set_id TEXT NOT NULL,
  granted_by TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL,
  PRIMARY KEY (vm_id, subject_kind, subject_id)
);
CREATE INDEX vm_grants_subject ON vm_grants (subject_kind, subject_id);
CREATE INDEX vm_grants_set ON vm_grants (permission_set_id);

-- The accounts the agent made on a server for users it is shared with
-- (§7.17.1): one a user and server, made when the user first connects.
-- revoked_at is set when the user loses connect on the server, and the
-- row is deleted once the agent has ended the account's processes and
-- removed its principal.
CREATE TABLE vm_guests (
  vm_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  login TEXT NOT NULL,
  uid INTEGER NOT NULL,
  created_at TIMESTAMP NOT NULL,
  revoked_at TIMESTAMP,
  PRIMARY KEY (vm_id, user_id)
);
CREATE INDEX vm_guests_user ON vm_guests (user_id);
