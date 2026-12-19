-- Quotas and the cost ledger (PRD §7.21, §10.1), used by internal/quotas
-- and internal/vms.

-- An admin's quota setting for a user or a group, over the defaults in
-- the configuration file. subject_kind is user or group; quota is one of
-- concurrent_vms, storage, vm_hours, cost, concurrent_jobs or job_hours;
-- limit_value is "unlimited" or the limit as text (a count, a size such
-- as 200G, hours, or dollars a month); action is warn, block or stop,
-- or empty with an unlimited limit.
CREATE TABLE quotas (
  subject_kind TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  quota TEXT NOT NULL,
  limit_value TEXT NOT NULL,
  action TEXT NOT NULL,
  updated_at TIMESTAMP NOT NULL,
  PRIMARY KEY (subject_kind, subject_id, quota)
);

-- A closed period of a server's (or, from M8, a volume's) estimated
-- cost. A server accrues while it has a live instance (bootstrapping,
-- running or stopping); a period ends at each state change, at each
-- change of the provider's estimate and at the end of each UTC month,
-- so a period never spans two months. hourly_cents is the rate the
-- period was charged at, null when the provider reported none (the
-- period still counts toward server hours). estimate_cents keeps
-- fractions of a cent, so short periods at small rates aren't lost.
-- billed_to is the user id, or 'pool' for an unclaimed pool server
-- (§7.5).
CREATE TABLE cost_ledger (
  id INTEGER PRIMARY KEY,
  vm_id TEXT,
  volume_id TEXT,
  template_id TEXT NOT NULL DEFAULT '',
  period_start TIMESTAMP NOT NULL,
  period_end TIMESTAMP NOT NULL,
  hourly_cents REAL,
  estimate_cents REAL NOT NULL,
  billed_to TEXT NOT NULL
);
CREATE INDEX cost_ledger_billed ON cost_ledger (billed_to, period_start);
CREATE INDEX cost_ledger_template ON cost_ledger (template_id, period_start);

-- cost_hourly_cents is the last hourly estimate the provider reported
-- for the server's instance, null for none. accrued_at is when the
-- server's open cost period started: set while it is bootstrapping,
-- running or stopping, null otherwise.
ALTER TABLE vms ADD COLUMN cost_hourly_cents REAL;
ALTER TABLE vms ADD COLUMN accrued_at TIMESTAMP;
UPDATE vms SET accrued_at = coalesce(running_since, updated_at) WHERE state IN ('bootstrapping', 'running', 'stopping');

-- The quota warnings already given: one per user, quota, UTC month
-- (period, as 2026-12) and level (warn_at for the share of a cap that
-- warns, limit for reaching it), so the audit log and the activity feed
-- hear of each once.
CREATE TABLE quota_warnings (
  user_id TEXT NOT NULL,
  quota TEXT NOT NULL,
  period TEXT NOT NULL,
  level TEXT NOT NULL,
  at TIMESTAMP NOT NULL,
  PRIMARY KEY (user_id, quota, period, level)
);
