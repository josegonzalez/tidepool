-- The SSH host keys Tidepool pins for the machines the gateway connects
-- to, and the keys they presented that didn't match (PRD §7.11.7,
-- §10.1), used by internal/hostkeys.

-- A row is one key of one machine. target_kind is vm (later also host)
-- and target_id the server's id. public_key is the key in
-- authorized_keys form without a comment; fingerprint is its SHA256
-- OpenSSH fingerprint. source is who reported it: agent (the machine's
-- own agent, over its mTLS channel) or first_use (presented to the
-- gateway). state is pinned (the gateway accepts it), pending (presented
-- while nothing was pinned, waiting for an admin), changed (presented
-- and not matching what is pinned) or retired (pinned once, or
-- dismissed). decided_by is the admin who accepted or dismissed it, or
-- agent.
CREATE TABLE host_keys (
  id TEXT PRIMARY KEY,
  target_kind TEXT NOT NULL,
  target_id TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  public_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  source TEXT NOT NULL,               -- agent | first_use
  state TEXT NOT NULL,                -- pinned | pending | changed | retired
  seen_at TIMESTAMP NOT NULL,
  decided_by TEXT,
  decided_at TIMESTAMP,
  UNIQUE (target_kind, target_id, fingerprint)
);
CREATE INDEX host_keys_state ON host_keys (state);
