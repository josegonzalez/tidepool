-- The control server's keys, join tokens and agent certificates (PRD
-- §7.4.4, §7.35.1, §8.7.1), used by internal/pki and internal/enroll.

-- A row is a key in <data_dir>/keys (ssh-ca.key, tls-ca.key,
-- oidc-signing.key) that was made or first loaded, with the SHA-256
-- fingerprint of its public key. The keys themselves are never stored
-- here. A row means things were issued with the key, so the server
-- refuses to start when the file is missing or holds another key.
CREATE TABLE pki_keys (
  name TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL
);

-- One-use join tokens, valid for 15 minutes. A vm token is bound to the
-- server it was made for (target_id); a host token carries the profile
-- and the initial labels (a JSON object) the host enrolls with. Only the
-- token's SHA-256 is kept. used_by names the agent that used it, as
-- vm:<id> or host:<id>.
CREATE TABLE join_tokens (
  id TEXT PRIMARY KEY,
  token_hash TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL,                 -- vm | host
  target_id TEXT,
  profile_id TEXT,
  labels TEXT,
  created_by TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  used_at TIMESTAMP,
  used_by TEXT,
  revoked_at TIMESTAMP
);
CREATE INDEX join_tokens_target ON join_tokens (kind, target_id);

-- The agents' mTLS certificates, issued by the TLS CA. Every request on
-- the agent listener checks the presented certificate's serial here, so a
-- revoked certificate stops working at once. replaced_by is the serial of
-- the certificate a renewal issued in its place.
CREATE TABLE agent_certs (
  serial TEXT PRIMARY KEY,
  agent_kind TEXT NOT NULL,           -- vm | host
  agent_id TEXT NOT NULL,
  join_token_id TEXT,
  not_before TIMESTAMP NOT NULL,
  not_after TIMESTAMP NOT NULL,
  issued_at TIMESTAMP NOT NULL,
  revoked_at TIMESTAMP,
  revoke_reason TEXT,                 -- renewed | terminated | deregistered | rejoined
  replaced_by TEXT
);
CREATE INDEX agent_certs_agent ON agent_certs (agent_kind, agent_id);
