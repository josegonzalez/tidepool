-- Key rotation (PRD §8.7.4): pki_keys holds every generation of a key,
-- not only one per name. name is the key's kind (ssh-ca.key, tls-ca.key,
-- oidc-signing.key, gateway-host.key) and file its file in
-- <data_dir>/keys: the name itself for the first generation, and
-- <name>.<generation>.key after. A key is next (published, not yet
-- signing), active (signing), retiring (trusted, no longer signing) or
-- retired (no longer trusted, its file deleted). activate_at and
-- retire_at are when the server moves a next key to active and a
-- retiring key to retired. The keys existing before are the active
-- first generation.
CREATE TABLE pki_keys_new (
  name TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK (generation >= 1),
  file TEXT NOT NULL UNIQUE,
  fingerprint TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('next', 'active', 'retiring', 'retired')),
  created_at TIMESTAMP NOT NULL,
  activate_at TIMESTAMP,
  activated_at TIMESTAMP,
  retire_at TIMESTAMP,
  retired_at TIMESTAMP,
  PRIMARY KEY (name, generation)
);
INSERT INTO pki_keys_new (name, generation, file, fingerprint, state, created_at, activated_at)
  SELECT name, 1, name, fingerprint, 'active', created_at, created_at FROM pki_keys;
DROP TABLE pki_keys;
ALTER TABLE pki_keys_new RENAME TO pki_keys;

-- At most one key of a name is in each of the next, active and retiring
-- states, so one rotation of a key runs at a time.
CREATE UNIQUE INDEX pki_keys_one_next ON pki_keys (name) WHERE state = 'next';
CREATE UNIQUE INDEX pki_keys_one_active ON pki_keys (name) WHERE state = 'active';
CREATE UNIQUE INDEX pki_keys_one_retiring ON pki_keys (name) WHERE state = 'retiring';
