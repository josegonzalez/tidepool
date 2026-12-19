-- Failure handling (PRD §7.34), used by internal/jobs and internal/vms.

-- initial_backoff_ms is the job's own wait before its first retry,
-- doubling after each, as a template's retries set it (§7.34.1); 0
-- takes the queue's.
ALTER TABLE jobs ADD COLUMN initial_backoff_ms INTEGER NOT NULL DEFAULT 0;

-- stuck_at is when a job that retries until it succeeds was found to
-- have failed 5 attempts in a row (§7.34.2), so admins are alerted once;
-- an admin's retry of a failed job clears it.
ALTER TABLE jobs ADD COLUMN stuck_at TIMESTAMP;

-- held_by is the provider, by lowercased name, a pending job waits for
-- while it is degraded (§7.34.4): its attempt didn't count, and it runs
-- once the provider recovers. A claim clears it.
ALTER TABLE jobs ADD COLUMN held_by TEXT;
CREATE INDEX jobs_held ON jobs (held_by) WHERE held_by IS NOT NULL;

-- state_since is when the server last changed state, which the
-- bootstrap deadline counts from (§7.4.1). Servers that are already
-- bootstrapping count from the upgrade.
ALTER TABLE vms ADD COLUMN state_since TIMESTAMP;
UPDATE vms SET state_since = strftime('%Y-%m-%d %H:%M:%f+00:00', 'now');

-- agent_missing_at is when a running server's agent was found missing
-- (§7.6.5): no heartbeat for three intervals. The next heartbeat, the
-- tunnel opening or a change of state clears it.
ALTER TABLE vms ADD COLUMN agent_missing_at TIMESTAMP;
