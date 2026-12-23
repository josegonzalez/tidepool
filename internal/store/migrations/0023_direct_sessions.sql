-- Direct sessions, which a server's agent records and uploads (PRD
-- §7.12, §7.13.4), used by internal/recording.

-- agent_ref is the agent's own name for a direct session, unique on its
-- server, so an upload the agent sends again after a lost answer names
-- the session it already made rather than making another. Gateway
-- sessions have none.
ALTER TABLE sessions ADD COLUMN agent_ref TEXT;
CREATE UNIQUE INDEX sessions_agent_ref ON sessions (target_kind, target_id, agent_ref) WHERE agent_ref IS NOT NULL;
