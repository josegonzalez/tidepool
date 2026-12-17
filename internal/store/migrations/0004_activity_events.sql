-- The activity feed (PRD §7.24, §14.2), used by internal/activity: what
-- happened to servers, sessions and jobs, in a line each. Entries are
-- never updated; they are deleted once older than the feed's retention.
CREATE TABLE activity_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TIMESTAMP NOT NULL,
  kind TEXT NOT NULL,                 -- lifecycle | session | job
  action TEXT NOT NULL,               -- <object>.<verb>, such as vm.running
  actor_id TEXT,                      -- the user who did it, or null for the system
  actor_name TEXT NOT NULL,
  owner_id TEXT,                      -- the user whose server or job it is
  target_type TEXT,                   -- vm | host | job
  target_id TEXT,
  target_name TEXT,
  summary TEXT NOT NULL               -- the line the feed shows after the target
);

CREATE INDEX activity_events_at ON activity_events (at);
CREATE INDEX activity_events_owner ON activity_events (owner_id, id);
CREATE INDEX activity_events_actor ON activity_events (actor_id, id);
CREATE INDEX activity_events_kind ON activity_events (kind, id);
