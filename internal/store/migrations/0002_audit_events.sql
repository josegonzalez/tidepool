-- The audit log (PRD §7.27), used by internal/audit. Entries are never
-- updated; retention.audit deletes them once they are old enough.
CREATE TABLE audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TIMESTAMP NOT NULL,
  actor_kind TEXT NOT NULL,           -- user | token | system | agent | anonymous
  actor_id TEXT,                      -- the user (also for a token), server or host id
  actor_name TEXT NOT NULL,
  token_id TEXT,                      -- the API token, for actor_kind token
  client_ip TEXT,
  request_id TEXT,
  request TEXT,                       -- method and route pattern of a request
  action TEXT NOT NULL,               -- <object>.<verb>, such as user.update
  outcome TEXT NOT NULL,              -- success | failure
  target_type TEXT,
  target_id TEXT,
  target_name TEXT,
  details TEXT,                       -- JSON, with before/after and secrets dropped
  status INTEGER,
  error_code TEXT,
  repeat_count INTEGER NOT NULL DEFAULT 1,  -- identical failures merged into the entry
  last_at TIMESTAMP                   -- the last of the merged failures
);

CREATE INDEX audit_events_at ON audit_events (at);
CREATE INDEX audit_events_actor ON audit_events (actor_id, at);
CREATE INDEX audit_events_action ON audit_events (action, at);
CREATE INDEX audit_events_outcome ON audit_events (outcome, at);
CREATE INDEX audit_events_target ON audit_events (target_type, target_id, at);
