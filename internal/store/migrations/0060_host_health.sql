-- The health of registered hosts (PRD §7.35.10), used by internal/hosts:
-- 'unknown' for a host not checked yet, 'ok', 'unreachable', or 'key_changed'
-- or 'key_pending' for one whose SSH host key waits for an admin.
-- health_changed_at is when it last changed, and health_error what keeps an
-- unreachable host from being reached, for admins only.
ALTER TABLE hosts ADD COLUMN health TEXT NOT NULL DEFAULT 'unknown'
  CHECK (health IN ('unknown', 'ok', 'unreachable', 'key_changed', 'key_pending'));
ALTER TABLE hosts ADD COLUMN health_error TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN health_changed_at DATETIME;
