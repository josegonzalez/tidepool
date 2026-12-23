-- Warnings before a server's idle and lifetime actions and before its
-- pause ends (PRD §7.22, §7.7.2), used by internal/vms.

-- A row is a warning that was sent: for the server, the reason (idle,
-- lifetime or pause), the deadline it warned of as the timers computed
-- it (unix seconds) and how long before it (lead_seconds). Keeping them
-- means a restart neither sends a warning again nor skips one, and an
-- action runs only once each of its warnings had its full lead. A
-- deadline that moves, as with activity, a pause or an extension, has no
-- rows, so its warnings are sent again; the rows of deadlines that moved
-- are deleted by the next timer check.
CREATE TABLE vm_warnings (
  vm_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  deadline INTEGER NOT NULL,
  lead_seconds INTEGER NOT NULL,
  sent_at TIMESTAMP NOT NULL,
  PRIMARY KEY (vm_id, reason, deadline, lead_seconds)
);
