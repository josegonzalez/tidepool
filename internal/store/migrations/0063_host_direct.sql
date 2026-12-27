-- Direct logins to registered hosts, past the gateway (PRD §7.35.4), used by
-- internal/hosts. direct_address and direct_port are where users reach the
-- host themselves, as an admin set them, '' for a host without direct logins.
-- direct_ready says that its agent has sshd let in the direct logins, on the
-- tunnel that is open, and direct_error what keeps it from that.
-- direct_revision goes up with each change to the host's leases, so the agent
-- can tell which of two lists is the newer.
ALTER TABLE hosts ADD COLUMN direct_address TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN direct_port INTEGER NOT NULL DEFAULT 22;
ALTER TABLE hosts ADD COLUMN direct_ready INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN direct_error TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN direct_revision INTEGER NOT NULL DEFAULT 0;

-- What lets a user log in to a host directly: the certificates made for the
-- lease name it, and are for the key with the fingerprint. Its host lets in
-- none of them once the lease ended, at expires_at or, when the user lost the
-- access before, at ended_at. A new one has another id, so an old certificate
-- stays refused when the user gets the access back.
CREATE TABLE host_direct_leases (
  id TEXT PRIMARY KEY,
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  login TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  agent_forwarding INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  ended_at TIMESTAMP
);
CREATE UNIQUE INDEX host_direct_leases_live ON host_direct_leases (host_id, user_id, login, fingerprint) WHERE ended_at IS NULL;
CREATE INDEX host_direct_leases_ended ON host_direct_leases (ended_at);
