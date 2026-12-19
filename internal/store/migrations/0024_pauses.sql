-- Pausing auto-termination and extending lifetimes (PRD §7.8, §7.7.2),
-- used by internal/vms.

-- A pause holds a server's idle timer, and its lifetime timer when
-- holds_lifetime is set, from created_at until expires_at, or until
-- removed_at when it was removed or replaced before it expired. The
-- timers count none of the time a pause held them, so they resume where
-- they were. Rows are kept for the history the timers need. override is
-- set when an admin set the pause past the template's pause rules.
CREATE TABLE pauses (
  id TEXT PRIMARY KEY,
  vm_id TEXT NOT NULL,
  set_by TEXT NOT NULL,
  holds_lifetime INTEGER NOT NULL,
  override INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  removed_at TIMESTAMP,
  removed_by TEXT
);
CREATE INDEX pauses_vm ON pauses (vm_id, created_at);

-- lifetime_extension_seconds is how far users extended the server's
-- current lifetime; it starts again at 0 with each new lifetime.
ALTER TABLE vms ADD COLUMN lifetime_extension_seconds INTEGER NOT NULL DEFAULT 0;
