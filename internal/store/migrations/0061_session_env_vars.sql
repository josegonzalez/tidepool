-- env_vars is how many environment variables the client of a file transfer
-- set in a session that depends on a break-glass grant (PRD §7.35.7), NULL
-- for none and for any other session: other sessions have them in their
-- recording, and a file transfer has none.
ALTER TABLE sessions ADD COLUMN env_vars INTEGER;
