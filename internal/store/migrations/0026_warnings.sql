-- Warnings before a server's idle and lifetime actions and before its
-- pause ends (PRD §7.22, §7.7.2), used by internal/vms.

-- A row is a warning that was sent: for the server, the reason (idle,
-- lifetime or pause), the deadline it warned of as the timers computed
-- it (unix seconds) and how long before it (lead_seconds). Keeping them
-- means a restart neither sends a warning again nor skips one. A warning
-- stands for its timer while the deadline moves later by less than its
-- lead, or moves earlier; a deadline that moves later by the lead or
-- more has it sent again. held marks a warning that put its action back,
-- as one sent when none of the timer's had been, which holds the action
-- until it has had its full lead. Rows that stand for no timer are
-- deleted once their deadline passes.
CREATE TABLE vm_warnings (
  vm_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  deadline INTEGER NOT NULL,
  lead_seconds INTEGER NOT NULL,
  sent_at TIMESTAMP NOT NULL,
  held INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (vm_id, reason, deadline, lead_seconds)
);
