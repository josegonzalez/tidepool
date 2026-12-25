-- Stored credentials for secret stores that can't accept a federated
-- identity token (PRD §7.19.4), used by internal/secretstores. credential
-- is the credential's fields as JSON, sealed with the provider
-- environment key with the store's id as associated data; NULL for a
-- store that federates. Nobody reads it back: the control server opens
-- it only to log in to the store on an agent's behalf.
ALTER TABLE secret_stores ADD COLUMN credential TEXT;
ALTER TABLE secret_stores ADD COLUMN credential_set_at TIMESTAMP;
ALTER TABLE secret_stores ADD COLUMN credential_set_by TEXT;
