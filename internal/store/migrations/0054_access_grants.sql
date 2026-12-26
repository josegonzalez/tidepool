-- Logins on registered hosts for a limited time (PRD §7.35.6), besides
-- what permission sets give, used by internal/hosts. login is an account
-- the hosts have, or '@self' for the user's own, the only one sudo is for.
-- label_selector is the JSON labels a grant for all hosts matching them
-- was asked for, null for one of a single host. source is 'jit' for an
-- approved request, request_id, or 'breakglass'. revoked_at and revoked_by
-- are when and who ended it early.
CREATE TABLE access_grants (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  login TEXT NOT NULL,
  sudo INTEGER NOT NULL DEFAULT 0,
  label_selector TEXT,
  source TEXT NOT NULL,
  request_id TEXT,
  starts_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  revoked_at TIMESTAMP,
  revoked_by TEXT
);
CREATE INDEX access_grants_user ON access_grants (user_id, expires_at);
-- The hosts a grant covers. ended_at is set once the grant has ended on
-- the host by itself, which can be before expires_at when its profile's
-- maximum duration was shortened, and is never undone.
CREATE TABLE access_grant_hosts (
  grant_id TEXT NOT NULL REFERENCES access_grants(id) ON DELETE CASCADE,
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  ended_at TIMESTAMP,
  PRIMARY KEY (grant_id, host_id)
);
CREATE INDEX access_grant_hosts_host ON access_grant_hosts (host_id);
