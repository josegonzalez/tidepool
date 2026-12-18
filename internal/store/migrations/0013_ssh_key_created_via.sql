-- How an SSH key was added (PRD §7.26.2), as api_tokens.created_via: in
-- a password session ('session') or signed in through the auth proxy
-- ('proxy'). Unlinking an account from its proxy identity deletes the
-- keys added through the proxy while the link lasted. Keys added before
-- this was recorded are 'unknown', and unlinking keeps them.
ALTER TABLE ssh_keys ADD COLUMN created_via TEXT NOT NULL DEFAULT 'unknown'
  CHECK (created_via IN ('unknown', 'session', 'proxy'));
