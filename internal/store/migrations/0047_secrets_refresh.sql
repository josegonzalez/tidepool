-- A refresh of a running server's secrets (PRD §7.19.2): when it was
-- asked, NULL when none is under way, and its id (the id of the
-- progress line that started it, which the agent's report of its end
-- carries).
ALTER TABLE vms ADD COLUMN secrets_refresh_at TIMESTAMP;
ALTER TABLE vms ADD COLUMN secrets_refresh_id INTEGER NOT NULL DEFAULT 0;
