-- Idle and lifetime timers (PRD §7.7), used by internal/vms.

-- lifetime_started_at is when the server's max lifetime began: the first
-- time it reached running, kept while it is stopped, and cleared when its
-- lifetime action stops it, so the next start begins a new lifetime.
ALTER TABLE vms ADD COLUMN lifetime_started_at TIMESTAMP;

-- Servers that already ran begin a fresh lifetime from the upgrade, in
-- the format Tidepool writes times in, so the first timer check doesn't
-- terminate a stopped server older than its max lifetime.
UPDATE vms SET lifetime_started_at = strftime('%Y-%m-%d %H:%M:%f+00:00', 'now') WHERE state IN ('running', 'stopped');
